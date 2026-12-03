//! Strict CBOR subset policy for Nitro COSE_Sign1 documents, layered on
//! `ciborium-ll`.
//!
//! Attestation bytes are parsed before the signature is checked, so this
//! accepts only shortest-form definite items that NSM emits, plus the one
//! bounded indefinite root map a real Nitro attestation document uses.

use ciborium_ll::{simple, Decoder, Encoder, Header};
use spr_decryption_wire::error::{ErrorCode, TvcError};

const COSE_SIGN1_TAG: u64 = 18;
const COSE_SIG_STRUCTURE_ELEMENTS: usize = 4;
const MAX_DEPTH: usize = 16;
const MAX_INDEFINITE_ROOT_MAP_ENTRIES: usize = 32;
const MAX_PREALLOC: usize = 64;
const MAX_CBOR_HEADER_BYTES: usize = 9;
const TEXT_SCRATCH_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CborKey {
    Int(i64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Cbor>),
    Map(Vec<(CborKey, Cbor)>),
}

impl Cbor {
    pub(crate) fn as_bytes(&self) -> Result<&[u8], TvcError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(boot()),
        }
    }

    pub(crate) fn as_str(&self) -> Result<&str, TvcError> {
        match self {
            Self::Text(text) => Ok(text),
            _ => Err(boot()),
        }
    }

    pub(crate) fn as_i64(&self) -> Result<i64, TvcError> {
        match self {
            Self::Int(value) => Ok(*value),
            _ => Err(boot()),
        }
    }

    pub(crate) fn as_array(&self) -> Result<&[Cbor], TvcError> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(boot()),
        }
    }

    pub(crate) fn as_map(&self) -> Result<&[(CborKey, Cbor)], TvcError> {
        match self {
            Self::Map(entries) => Ok(entries),
            _ => Err(boot()),
        }
    }

    pub(crate) fn map_get<'a>(&'a self, key: &CborKey) -> Result<&'a Cbor, TvcError> {
        self.as_map()?
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
            .ok_or_else(boot)
    }
}

fn boot() -> TvcError {
    TvcError::new(ErrorCode::BootProofUnverified)
}

struct StrictDecoder<'a> {
    input: &'a [u8],
    decoder: Decoder<&'a [u8]>,
    allow_indefinite_root_map: bool,
}

impl<'a> StrictDecoder<'a> {
    fn decode(input: &'a [u8], allow_indefinite_root_map: bool) -> Result<Cbor, TvcError> {
        let mut reader = Self {
            input,
            decoder: Decoder::from(input),
            allow_indefinite_root_map,
        };
        let value = reader.read_value(0)?;
        if reader.decoder.offset() != input.len() {
            return Err(boot());
        }
        Ok(value)
    }

    fn remaining(&mut self) -> usize {
        self.input.len().saturating_sub(self.decoder.offset())
    }

    /// Pulls the next CBOR header and verifies its wire bytes equal `ciborium-ll`'s
    /// shortest-form encoding of the same header.
    fn pull_canonical(&mut self) -> Result<Header, TvcError> {
        let start = self.decoder.offset();
        let header = self.decoder.pull().map_err(|_| boot())?;
        let end = self.decoder.offset();
        let mut canonical = [0u8; MAX_CBOR_HEADER_BYTES];
        let mut writer = &mut canonical[..];
        Encoder::from(&mut writer)
            .push(header)
            .map_err(|_| boot())?;
        let canonical_len = MAX_CBOR_HEADER_BYTES - writer.len();
        if self.input.get(start..end) != Some(&canonical[..canonical_len]) {
            return Err(boot());
        }
        Ok(header)
    }

    fn read_value(&mut self, depth: usize) -> Result<Cbor, TvcError> {
        if depth > MAX_DEPTH {
            return Err(boot());
        }
        let header = self.pull_canonical()?;
        self.read_header(header, depth)
    }

    fn read_header(&mut self, header: Header, depth: usize) -> Result<Cbor, TvcError> {
        match header {
            Header::Positive(n) => Ok(Cbor::Int(i64::try_from(n).map_err(|_| boot())?)),
            Header::Negative(n) => {
                let value = i64::try_from(n)
                    .ok()
                    .and_then(|magnitude| (-1i64).checked_sub(magnitude))
                    .ok_or_else(boot)?;
                Ok(Cbor::Int(value))
            }
            Header::Simple(simple::FALSE) => Ok(Cbor::Bool(false)),
            Header::Simple(simple::TRUE) => Ok(Cbor::Bool(true)),
            Header::Simple(simple::NULL) => Ok(Cbor::Null),
            Header::Bytes(Some(len)) => Ok(Cbor::Bytes(self.read_bytes(len)?)),
            Header::Text(Some(len)) => Ok(Cbor::Text(self.read_text(len)?)),
            Header::Array(Some(len)) => {
                if len > self.remaining() {
                    return Err(boot());
                }
                let mut items = Vec::with_capacity(len.min(MAX_PREALLOC));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            Header::Map(Some(len)) => {
                if len > self.remaining() / 2 {
                    return Err(boot());
                }
                let mut entries = Vec::with_capacity(len.min(MAX_PREALLOC));
                for _ in 0..len {
                    let key = map_key(self.read_value(depth + 1)?)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(boot());
                    }
                    entries.push((key, self.read_value(depth + 1)?));
                }
                Ok(Cbor::Map(entries))
            }
            Header::Map(None) if depth == 0 && self.allow_indefinite_root_map => {
                self.read_indefinite_root_map(depth)
            }
            Header::Tag(COSE_SIGN1_TAG) if depth == 0 => self.read_value(depth + 1),
            _ => Err(boot()),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<Vec<u8>, TvcError> {
        if len > self.remaining() {
            return Err(boot());
        }
        let mut out = vec![0u8; len];
        let mut segments = self.decoder.bytes(Some(len));
        if let Some(mut segment) = segments.pull().map_err(|_| boot())? {
            if len > 0 {
                let _ = segment.pull(&mut out).map_err(|_| boot())?;
            }
        }
        Ok(out)
    }

    fn read_text(&mut self, len: usize) -> Result<String, TvcError> {
        if len > self.remaining() {
            return Err(boot());
        }
        let mut text = String::with_capacity(len.min(MAX_PREALLOC));
        let mut scratch = [0u8; TEXT_SCRATCH_BYTES];
        let mut segments = self.decoder.text(Some(len));
        while let Some(mut segment) = segments.pull().map_err(|_| boot())? {
            while let Some(chunk) = segment.pull(&mut scratch).map_err(|_| boot())? {
                text.push_str(chunk);
            }
        }
        Ok(text)
    }

    fn read_indefinite_root_map(&mut self, depth: usize) -> Result<Cbor, TvcError> {
        let mut entries = Vec::new();
        loop {
            let key_header = self.pull_canonical()?;
            if matches!(key_header, Header::Break) {
                return Ok(Cbor::Map(entries));
            }
            if entries.len() >= MAX_INDEFINITE_ROOT_MAP_ENTRIES {
                return Err(boot());
            }
            let key = map_key(self.read_header(key_header, depth + 1)?)?;
            if entries.iter().any(|(existing, _)| existing == &key) {
                return Err(boot());
            }
            let value_header = self.pull_canonical()?;
            if matches!(value_header, Header::Break) {
                return Err(boot());
            }
            let value = self.read_header(value_header, depth + 1)?;
            entries.push((key, value));
        }
    }
}

fn map_key(value: Cbor) -> Result<CborKey, TvcError> {
    match value {
        Cbor::Int(value) => Ok(CborKey::Int(value)),
        Cbor::Text(value) => Ok(CborKey::Text(value)),
        _ => Err(boot()),
    }
}

pub(crate) fn decode_cbor(bytes: &[u8]) -> Result<Cbor, TvcError> {
    StrictDecoder::decode(bytes, false)
}

pub(crate) fn decode_nitro_cbor(bytes: &[u8]) -> Result<Cbor, TvcError> {
    StrictDecoder::decode(bytes, true)
}

/// `["Signature1", protected, h'', payload]`, definite-length.
pub(crate) fn encode_cose_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = Encoder::from(&mut out);
    encoder
        .push(Header::Array(Some(COSE_SIG_STRUCTURE_ELEMENTS)))
        .expect("Vec write cannot fail");
    encoder
        .text("Signature1", None)
        .expect("Vec write cannot fail");
    for item in [protected, &[][..], payload] {
        encoder.bytes(item, None).expect("Vec write cannot fail");
    }
    out
}

#[cfg(test)]
#[path = "../../tests/unit/cbor.rs"]
mod tests;
