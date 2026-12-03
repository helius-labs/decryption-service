//! Zero-copy strict CBOR subset policy for Nitro COSE_Sign1 documents, layered on
//! `ciborium-ll`.
//!
//! Attestation bytes are parsed before the signature is checked, so this
//! accepts only shortest-form definite items that NSM emits, plus the one
//! bounded indefinite root map a real Nitro attestation document uses.

use ciborium_ll::{simple, Decoder, Encoder, Header};
use spr_decryption_wire::error::TvcError;

use super::unverified;

const COSE_SIGN1_TAG: u64 = 18;
const MAX_DEPTH: usize = 16;
/// Nitro documents carry at most 32 PCRs; the cap also bounds the duplicate-key scan.
const MAX_MAP_ENTRIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CborKey<'a> {
    Int(i64),
    Text(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cbor<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Bool(bool),
    Null,
    Array(Vec<Cbor<'a>>),
    Map(Vec<(CborKey<'a>, Cbor<'a>)>),
}

impl<'a> Cbor<'a> {
    pub(crate) fn as_bytes(&self) -> Result<&'a [u8], TvcError> {
        match self {
            Self::Bytes(bytes) => Ok(bytes),
            _ => Err(unverified()),
        }
    }

    pub(crate) fn as_str(&self) -> Result<&'a str, TvcError> {
        match self {
            Self::Text(text) => Ok(text),
            _ => Err(unverified()),
        }
    }

    pub(crate) fn as_i64(&self) -> Result<i64, TvcError> {
        match self {
            Self::Int(value) => Ok(*value),
            _ => Err(unverified()),
        }
    }

    pub(crate) fn as_array(&self) -> Result<&[Cbor<'a>], TvcError> {
        match self {
            Self::Array(items) => Ok(items),
            _ => Err(unverified()),
        }
    }

    pub(crate) fn as_map(&self) -> Result<&[(CborKey<'a>, Cbor<'a>)], TvcError> {
        match self {
            Self::Map(entries) => Ok(entries),
            _ => Err(unverified()),
        }
    }

    pub(crate) fn map_get_str(&self, key: &str) -> Result<&Cbor<'a>, TvcError> {
        self.as_map()?
            .iter()
            .find(|(candidate, _)| matches!(candidate, CborKey::Text(k) if *k == key))
            .map(|(_, value)| value)
            .ok_or_else(unverified)
    }

    pub(crate) fn map_get_int(&self, key: i64) -> Result<&Cbor<'a>, TvcError> {
        self.as_map()?
            .iter()
            .find(|(candidate, _)| matches!(candidate, CborKey::Int(k) if *k == key))
            .map(|(_, value)| value)
            .ok_or_else(unverified)
    }
}

struct StrictDecoder<'a> {
    input: &'a [u8],
    base: usize,
    decoder: Decoder<&'a [u8]>,
    allow_indefinite_root_map: bool,
}

impl<'a> StrictDecoder<'a> {
    fn decode(input: &'a [u8], allow_indefinite_root_map: bool) -> Result<Cbor<'a>, TvcError> {
        let mut reader = Self {
            input,
            base: 0,
            decoder: Decoder::from(input),
            allow_indefinite_root_map,
        };
        let value = reader.read_value(0)?;
        if reader.cursor() != input.len() {
            return Err(unverified());
        }
        Ok(value)
    }

    #[inline]
    fn cursor(&mut self) -> usize {
        self.base + self.decoder.offset()
    }

    #[inline]
    fn remaining(&mut self) -> usize {
        self.input.len().saturating_sub(self.cursor())
    }

    /// Pulls the next CBOR header and verifies its wire bytes equal `ciborium-ll`'s
    /// shortest-form encoding of the same header.
    fn pull_canonical(&mut self) -> Result<Header, TvcError> {
        let start = self.cursor();
        let header = self.decoder.pull().map_err(|_| unverified())?;
        let end = self.cursor();
        let mut canonical = [0u8; 9];
        let mut writer = &mut canonical[..];
        Encoder::from(&mut writer)
            .push(header)
            .map_err(|_| unverified())?;
        let canonical_len = 9 - writer.len();
        if self.input.get(start..end) != Some(&canonical[..canonical_len]) {
            return Err(unverified());
        }
        Ok(header)
    }

    fn read_value(&mut self, depth: usize) -> Result<Cbor<'a>, TvcError> {
        if depth > MAX_DEPTH {
            return Err(unverified());
        }
        let header = self.pull_canonical()?;
        self.read_header(header, depth)
    }

    fn read_header(&mut self, header: Header, depth: usize) -> Result<Cbor<'a>, TvcError> {
        match header {
            Header::Positive(n) => Ok(Cbor::Int(i64::try_from(n).map_err(|_| unverified())?)),
            Header::Negative(n) => {
                let value = i64::try_from(n)
                    .ok()
                    .and_then(|magnitude| (-1i64).checked_sub(magnitude))
                    .ok_or_else(unverified)?;
                Ok(Cbor::Int(value))
            }
            Header::Simple(simple::FALSE) => Ok(Cbor::Bool(false)),
            Header::Simple(simple::TRUE) => Ok(Cbor::Bool(true)),
            Header::Simple(simple::NULL) => Ok(Cbor::Null),
            Header::Bytes(Some(len)) => Ok(Cbor::Bytes(self.read_bytes(len)?)),
            Header::Text(Some(len)) => Ok(Cbor::Text(self.read_text(len)?)),
            Header::Array(Some(len)) => {
                if len > self.remaining() {
                    return Err(unverified());
                }
                let mut items = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            Header::Map(Some(len)) => {
                if len > MAX_MAP_ENTRIES {
                    return Err(unverified());
                }
                let mut entries = Vec::with_capacity(len);
                for _ in 0..len {
                    let key = map_key(self.read_value(depth + 1)?)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err(unverified());
                    }
                    entries.push((key, self.read_value(depth + 1)?));
                }
                Ok(Cbor::Map(entries))
            }
            Header::Map(None) if depth == 0 && self.allow_indefinite_root_map => {
                self.read_indefinite_root_map(depth)
            }
            Header::Tag(COSE_SIGN1_TAG) if depth == 0 => self.read_value(depth + 1),
            _ => Err(unverified()),
        }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], TvcError> {
        let start = self.cursor();
        let end = start.checked_add(len).ok_or_else(unverified)?;
        let slice = self.input.get(start..end).ok_or_else(unverified)?;
        self.base = end;
        self.decoder = Decoder::from(&self.input[end..]);
        Ok(slice)
    }

    fn read_text(&mut self, len: usize) -> Result<&'a str, TvcError> {
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).map_err(|_| unverified())
    }

    fn read_indefinite_root_map(&mut self, depth: usize) -> Result<Cbor<'a>, TvcError> {
        let mut entries = Vec::new();
        loop {
            let key_header = self.pull_canonical()?;
            if matches!(key_header, Header::Break) {
                return Ok(Cbor::Map(entries));
            }
            if entries.len() >= MAX_MAP_ENTRIES {
                return Err(unverified());
            }
            let key = map_key(self.read_header(key_header, depth + 1)?)?;
            if entries.iter().any(|(existing, _)| existing == &key) {
                return Err(unverified());
            }
            let value_header = self.pull_canonical()?;
            if matches!(value_header, Header::Break) {
                return Err(unverified());
            }
            let value = self.read_header(value_header, depth + 1)?;
            entries.push((key, value));
        }
    }
}

fn map_key<'a>(value: Cbor<'a>) -> Result<CborKey<'a>, TvcError> {
    match value {
        Cbor::Int(value) => Ok(CborKey::Int(value)),
        Cbor::Text(value) => Ok(CborKey::Text(value)),
        _ => Err(unverified()),
    }
}

pub(crate) fn decode_cbor(bytes: &[u8]) -> Result<Cbor<'_>, TvcError> {
    StrictDecoder::decode(bytes, false)
}

pub(crate) fn decode_nitro_cbor(bytes: &[u8]) -> Result<Cbor<'_>, TvcError> {
    StrictDecoder::decode(bytes, true)
}

/// `["Signature1", protected, h'', payload]`, definite-length.
pub(crate) fn encode_cose_sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected.len() + payload.len() + 32);
    let mut encoder = Encoder::from(&mut out);
    encoder
        .push(Header::Array(Some(4)))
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
