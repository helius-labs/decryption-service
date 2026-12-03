//! Strict JSON, RFC 8785 JCS, single-pass lowercase hex, and canonical decimal `u64`.

use std::io::{self, Write};

use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::Serialize;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::constants::SHA256_LEN;
use crate::error::{ErrorCode, TvcError};

const LOWER_HEX: [u8; 256] = {
    let mut table = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 10 {
        table[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
        table[(b'a' + i) as usize] = 10 + i;
        i += 1;
    }
    table
};

pub fn encode_lower_hex(bytes: &[u8]) -> String {
    ::hex::encode(bytes)
}

#[inline]
pub(crate) fn write_lower_hex_to(out: &mut impl Write, bytes: &[u8]) -> Result<(), TvcError> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut chunk = [0u8; 512];
    for slice in bytes.chunks(256) {
        let (pairs, _) = chunk.as_chunks_mut::<2>();
        for (dst, &b) in pairs.iter_mut().zip(slice) {
            dst[0] = DIGITS[(b >> 4) as usize];
            dst[1] = DIGITS[(b & 0x0f) as usize];
        }
        out.write_all(&chunk[..slice.len() * 2])
            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    }
    Ok(())
}

#[inline]
pub(crate) fn write_decimal_u64_to(out: &mut impl Write, mut n: u64) -> Result<(), TvcError> {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.write_all(&buf[i..])
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

#[inline]
pub(crate) fn write_json_str_to(out: &mut impl Write, value: &str) -> Result<(), TvcError> {
    serde_json::to_writer(out, value).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

#[inline]
fn decode_lower_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), TvcError> {
    if bytes.len() != out.len() * 2 {
        return Err(TvcError::new(ErrorCode::InvalidHex));
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    for (dst, &[c0, c1]) in out.iter_mut().zip(pairs) {
        let hi = LOWER_HEX[c0 as usize];
        let lo = LOWER_HEX[c1 as usize];
        if (hi | lo) & 0xF0 != 0 {
            return Err(TvcError::new(ErrorCode::InvalidHex));
        }
        *dst = (hi << 4) | lo;
    }
    Ok(())
}

pub fn decode_lower_hex(input: &str) -> Result<Vec<u8>, TvcError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(TvcError::new(ErrorCode::InvalidHex));
    }
    let mut out = vec![0u8; bytes.len() / 2];
    decode_lower_hex_into(bytes, &mut out)?;
    Ok(out)
}

pub fn decode_lower_hex_array<const N: usize>(input: &str) -> Result<[u8; N], TvcError> {
    let mut out = [0u8; N];
    decode_lower_hex_into(input.as_bytes(), &mut out)?;
    Ok(out)
}

pub fn decode_decimal_u64(input: &str) -> Result<u64, TvcError> {
    if input.is_empty()
        || (input.len() > 1 && input.as_bytes()[0] == b'0')
        || !input.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(TvcError::new(ErrorCode::InvalidDecimal));
    }
    input
        .parse()
        .map_err(|_| TvcError::new(ErrorCode::InvalidDecimal))
}

struct StrFnVisitor<F>(F);

impl<'de, T, F: FnOnce(&str) -> Result<T, TvcError>> Visitor<'de> for StrFnVisitor<F> {
    type Value = T;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        (self.0)(v).map_err(de::Error::custom)
    }
}

/// `#[serde(with = "hex")]`: binary fields as lowercase hex strings.
pub mod hex {
    use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
    use serde::ser::Serializer;

    use super::{decode_lower_hex, decode_lower_hex_array, encode_lower_hex, StrFnVisitor};

    pub trait Hex: Sized {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error>;
        fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>;
    }

    pub fn serialize<T: Hex, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
        value.serialize(serializer)
    }

    pub fn deserialize<'de, T: Hex, D: Deserializer<'de>>(deserializer: D) -> Result<T, D::Error> {
        T::deserialize(deserializer)
    }

    impl Hex for Vec<u8> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&encode_lower_hex(self))
        }

        fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_str(StrFnVisitor(decode_lower_hex))
        }
    }

    impl<const N: usize> Hex for [u8; N] {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&encode_lower_hex(self))
        }

        fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_str(StrFnVisitor(decode_lower_hex_array::<N>))
        }
    }

    struct HexItem(Vec<u8>);

    impl<'de> Deserialize<'de> for HexItem {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer
                .deserialize_str(StrFnVisitor(decode_lower_hex))
                .map(Self)
        }
    }

    impl Hex for Vec<Vec<u8>> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_seq(self.iter().map(|value| encode_lower_hex(value)))
        }

        fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct SeqVisitor;

            impl<'de> Visitor<'de> for SeqVisitor {
                type Value = Vec<Vec<u8>>;

                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("array of hex strings")
                }

                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                    while let Some(HexItem(item)) = seq.next_element()? {
                        out.push(item);
                    }
                    Ok(out)
                }
            }

            deserializer.deserialize_seq(SeqVisitor)
        }
    }

    impl Hex for &[u8] {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&encode_lower_hex(self))
        }

        fn deserialize<'de, D: Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
            Err(de::Error::custom("cannot deserialize borrowed hex slice"))
        }
    }
}

/// `#[serde(with = "decimal_u64")]`: a `u64` as a canonical decimal string.
pub mod decimal_u64 {
    use serde::de::Deserializer;
    use serde::ser::Serializer;

    use super::{decode_decimal_u64, StrFnVisitor};

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 20];
        let mut n = *value;
        let mut i = buf.len();
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        let s = std::str::from_utf8(&buf[i..]).expect("ASCII digits");
        serializer.serialize_str(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        deserializer.deserialize_str(StrFnVisitor(decode_decimal_u64))
    }
}

struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("JSON value")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| de::Error::custom("non-finite number"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(StrictJsonValue(value)) = seq.next_element()? {
                    out.push(value);
                }
                Ok(Value::Array(out))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some((key, StrictJsonValue(value))) =
                    map.next_entry::<String, StrictJsonValue>()?
                {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom(ErrorCode::DuplicateJsonField.as_str()));
                    }
                    out.insert(key, value);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

pub(crate) fn classify_json_error(error: &serde_json::Error) -> ErrorCode {
    let message = error.to_string();
    if message.starts_with(ErrorCode::DuplicateJsonField.as_str())
        || message.contains("duplicate field")
    {
        ErrorCode::DuplicateJsonField
    } else if message.contains("unknown field") {
        ErrorCode::UnknownJsonField
    } else if message.starts_with(ErrorCode::InvalidHex.as_str()) {
        ErrorCode::InvalidHex
    } else if message.starts_with(ErrorCode::InvalidDecimal.as_str()) {
        ErrorCode::InvalidDecimal
    } else {
        ErrorCode::InvalidCanonicalJson
    }
}

pub(crate) fn parse_strict_value(input: &str) -> Result<Value, TvcError> {
    let mut de = serde_json::Deserializer::from_str(input);
    let StrictJsonValue(value) = StrictJsonValue::deserialize(&mut de)
        .map_err(|error| TvcError::new(classify_json_error(&error)))?;
    de.end()
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    Ok(value)
}

/// Zero-DOM strict JSON parser for flat structs with `#[serde(deny_unknown_fields)]`
/// (no maps or internally-tagged enums). Rejects duplicate fields, unknown fields,
/// invalid hex/decimal encodings, and trailing data directly from `&str`.
pub fn parse_strict_struct<T: DeserializeOwned>(input: &str) -> Result<T, TvcError> {
    serde_json::from_str(input).map_err(|error| TvcError::new(classify_json_error(&error)))
}

/// Parse JSON, rejecting duplicate keys, unknown fields (via serde), and trailing data.
pub fn parse_strict_json<T: DeserializeOwned>(input: &str) -> Result<T, TvcError> {
    serde_json::from_value(parse_strict_value(input)?)
        .map_err(|error| TvcError::new(classify_json_error(&error)))
}

/// Parses JSON once, verifies it is exact RFC 8785 canonical JSON without allocating
/// a canonical string copy, and deserializes `T` from the same parsed value.
pub fn parse_canonical_json<T: DeserializeOwned>(input: &str) -> Result<T, TvcError> {
    let value = parse_strict_value(input)?;
    if !is_rfc8785_value(&value, input) {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    serde_json::from_value(value).map_err(|error| TvcError::new(classify_json_error(&error)))
}

pub fn to_canonical_value<T: Serialize>(value: &T) -> Result<Value, TvcError> {
    serde_json::to_value(value).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

fn write_json_string(out: &mut impl Write, value: &str) -> Result<(), TvcError> {
    serde_json::to_writer(out, value).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

pub(crate) fn write_jcs(out: &mut impl Write, value: &Value) -> Result<(), TvcError> {
    match value {
        Value::Null => out.write_all(b"null"),
        Value::Bool(true) => out.write_all(b"true"),
        Value::Bool(false) => out.write_all(b"false"),
        Value::Number(n) => {
            if n.is_f64() {
                return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
            }
            write!(out, "{n}")
        }
        Value::String(s) => return write_json_string(out, s),
        Value::Array(items) => {
            out.write_all(b"[")
                .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")
                        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
                }
                write_jcs(out, item)?;
            }
            out.write_all(b"]")
        }
        Value::Object(map) => {
            out.write_all(b"{")
                .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
            // `serde_json::Map` (without `preserve_order`) is a `BTreeMap` in UTF-8 order.
            // For pure-ASCII keys, UTF-8 byte order equals RFC 8785 UTF-16 code-unit order,
            // so we avoid allocating and sorting a temporary `Vec` on every object.
            if map.keys().all(|k| k.is_ascii()) {
                for (i, (key, value)) in map.iter().enumerate() {
                    if i > 0 {
                        out.write_all(b",")
                            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
                    }
                    write_json_string(out, key)?;
                    out.write_all(b":")
                        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
                    write_jcs(out, value)?;
                }
            } else {
                let mut pairs: Vec<_> = map.iter().collect();
                pairs.sort_unstable_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                for (i, (key, value)) in pairs.into_iter().enumerate() {
                    if i > 0 {
                        out.write_all(b",")
                            .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
                    }
                    write_json_string(out, key)?;
                    out.write_all(b":")
                        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
                    write_jcs(out, value)?;
                }
            }
            out.write_all(b"}")
        }
    }
    .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

pub(crate) struct MatchWriter<'a> {
    remaining: &'a [u8],
}

impl<'a> MatchWriter<'a> {
    pub(crate) fn new(expected: &'a str) -> Self {
        Self {
            remaining: expected.as_bytes(),
        }
    }

    pub(crate) fn remaining_len(&self) -> usize {
        self.remaining.len()
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.remaining.is_empty()
    }
}

impl Write for MatchWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(rest) = self.remaining.strip_prefix(buf) {
            self.remaining = rest;
            Ok(buf.len())
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidData, "jcs mismatch"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct HashWriter(Sha256);

impl HashWriter {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut sha = Sha256::new();
        sha.update(domain);
        sha.update([0u8]);
        Self(sha)
    }

    pub(crate) fn finalize(self) -> [u8; SHA256_LEN] {
        self.0.finalize().into()
    }
}

impl Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn is_rfc8785_value(value: &Value, expected: &str) -> bool {
    let mut matcher = MatchWriter::new(expected);
    write_jcs(&mut matcher, value).is_ok() && matcher.is_complete()
}

/// Streams `SHA-256(domain || 0x00 || JCS(value))` with zero intermediate string allocation.
pub(crate) fn jcs_domain_hash(domain: &[u8], value: &Value) -> Result<[u8; SHA256_LEN], TvcError> {
    let mut writer = HashWriter::new(domain);
    write_jcs(&mut writer, value)?;
    Ok(writer.finalize())
}

/// RFC 8785 JSON Canonicalization Scheme over a JSON value.
pub fn canonicalize_json_value(value: &Value) -> Result<String, TvcError> {
    let mut out = Vec::new();
    write_jcs(&mut out, value)?;
    String::from_utf8(out).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

pub fn jcs_serialize<T: Serialize>(value: &T) -> Result<String, TvcError> {
    canonicalize_json_value(&to_canonical_value(value)?)
}

pub fn is_rfc8785(input: &str) -> bool {
    parse_strict_value(input).is_ok_and(|value| is_rfc8785_value(&value, input))
}
