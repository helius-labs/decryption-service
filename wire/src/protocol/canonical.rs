//! Canonical JSON writers and parsers, body sizing, digests, and off-chain messages.

use std::collections::HashSet;
use std::io::Write;

use sha3::{Digest, Sha3_256};

use super::{
    DecryptItem, EncryptedRequest, EncryptedResponse, KeyRecipient, Network, OperationKind,
    OperationProofPayload, RequestKeyProofPayload, ServiceOperation, ServiceRequest, ServiceResult,
    ViewGrant, ADDRESS_LEN, DECRYPT_LABEL, EXPORT_LABEL, EXPORT_WARNING, MAX_KEY_RECIPIENTS,
    MAX_VIEW_GRANT_MS, OWNER_SIGNATURE_LEN, SERVICE_REQUEST_DIGEST_DOMAIN,
    VIEW_GRANT_DIGEST_DOMAIN, VIEW_GRANT_LABEL,
};
use crate::constants::{MAX_ENCRYPTED_REQUEST_BYTES, SHA3_256_LEN};
use crate::encoding::{
    encode_lower_hex, jcs_serialize, parse_strict_struct, write_decimal_u64_to, write_json_str_to,
    write_lower_hex_to, HashWriter, MatchWriter,
};
use crate::error::{ErrorCode, TvcError};
use crate::frame::FRAME_OVERHEAD;

/// Bytes of `{"ciphertext":""}`, the canonical `EncryptedRequest` around its hex ciphertext.
const ENCRYPTED_REQUEST_WRAPPER_LEN: usize = br#"{"ciphertext":""}"#.len();

/// HTTP body of an `EncryptedRequest` whose ciphertext is a frame around `inner_len` bytes.
pub fn encrypted_request_http_len(inner_len: usize) -> Result<usize, TvcError> {
    let hex_len = (inner_len + FRAME_OVERHEAD)
        .checked_mul(2)
        .ok_or_else(|| TvcError::new(ErrorCode::RequestTooLarge))?;
    ENCRYPTED_REQUEST_WRAPPER_LEN
        .checked_add(hex_len)
        .ok_or_else(|| TvcError::new(ErrorCode::RequestTooLarge))
}

/// Largest canonical inner JSON whose encrypted HTTP body can fit in the cap.
pub fn max_inner_len() -> Result<usize, TvcError> {
    let cap = usize::try_from(MAX_ENCRYPTED_REQUEST_BYTES)
        .map_err(|_| TvcError::new(ErrorCode::RequestTooLarge))?;
    Ok(cap.saturating_sub(encrypted_request_http_len(0)?) / 2)
}

#[inline]
fn write_raw(out: &mut impl Write, bytes: &[u8]) -> Result<(), TvcError> {
    out.write_all(bytes)
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

fn write_list_jcs<W: Write, T>(
    out: &mut W,
    items: &[T],
    write_item: impl Fn(&mut W, &T) -> Result<(), TvcError>,
) -> Result<(), TvcError> {
    write_raw(out, b"[")?;
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            write_raw(out, b",")?;
        }
        write_item(out, item)?;
    }
    write_raw(out, b"]")
}

fn write_decrypt_item_jcs(out: &mut impl Write, item: &DecryptItem) -> Result<(), TvcError> {
    write_raw(out, br#"{"ciphertext":""#)?;
    write_lower_hex_to(out, &item.ciphertext)?;
    write_raw(out, br#"","label":""#)?;
    write_raw(out, item.label.as_str().as_bytes())?;
    write_raw(out, br#"","salt":""#)?;
    write_lower_hex_to(out, &item.salt)?;
    write_raw(out, br#"","slot_index":""#)?;
    write_decimal_u64_to(out, item.slot_index)?;
    write_raw(out, br#"","tag":""#)?;
    write_lower_hex_to(out, &item.tag)?;
    write_raw(out, br#""}"#)
}

/// Streams a [`ViewGrant`] in exact RFC 8785 canonical JSON.
pub fn write_view_grant_jcs(
    out: &mut impl Write,
    grant: &ViewGrant,
    include_signature: bool,
) -> Result<(), TvcError> {
    write_raw(out, br#"{"expiry_ms":""#)?;
    write_decimal_u64_to(out, grant.expiry_ms)?;
    write_raw(out, br#"","grantee":"#)?;
    write_json_str_to(out, &grant.grantee)?;
    write_raw(out, br#","network":""#)?;
    write_raw(out, grant.network.as_str().as_bytes())?;
    write_raw(out, br#"","not_before_ms":""#)?;
    write_decimal_u64_to(out, grant.not_before_ms)?;
    write_raw(out, br#"","owner":"#)?;
    write_json_str_to(out, &grant.owner)?;
    if include_signature {
        write_raw(out, br#","signature":""#)?;
        write_lower_hex_to(out, &grant.signature)?;
        write_raw(out, br#""}"#)
    } else {
        write_raw(out, b"}")
    }
}

/// Borrowed view of a [`ServiceOperation`] for JCS streaming and hashing.
#[derive(Clone, Copy)]
pub enum ServiceOperationRef<'a> {
    EncryptionKeys {
        recipients: &'a [KeyRecipient],
    },
    Decrypt {
        signer: &'a str,
        signature: Option<&'a [u8]>,
        items: &'a [DecryptItem],
        grant: Option<&'a ViewGrant>,
    },
    Export {
        owner: &'a str,
        signature: Option<&'a [u8]>,
    },
}

impl ServiceOperationRef<'_> {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::EncryptionKeys { .. } => OperationKind::ServiceEncryptionKeys,
            Self::Decrypt { .. } => OperationKind::ServiceDecrypt,
            Self::Export { .. } => OperationKind::ServiceExport,
        }
    }

    fn without_signature(mut self) -> Self {
        if let Self::Decrypt { signature, .. } | Self::Export { signature, .. } = &mut self {
            *signature = None;
        }
        self
    }
}

/// Borrowed view of a [`ServiceRequest`] for JCS streaming and hashing.
pub struct ServiceRequestRef<'a> {
    pub version: u8,
    pub client_response_public_key: &'a [u8],
    pub operation: ServiceOperationRef<'a>,
}

/// Exact byte length of `,"signature":"<130 lowercase hex>"` in canonical `Decrypt` and `Export`
/// JSON.
const SIGNATURE_FIELD_JCS_LEN: usize = 15 + OWNER_SIGNATURE_LEN * 2;

/// Streams a [`ServiceRequestRef`] in exact RFC 8785 canonical JSON.
pub fn write_service_request_ref_jcs(
    out: &mut impl Write,
    request: &ServiceRequestRef<'_>,
) -> Result<(), TvcError> {
    write_service_request_ref_jcs_impl(out, request, &mut |_| {})
}

/// Computes `(service_request_digest, signed_jcs_byte_len)` for a [`ServiceRequestRef`]
/// in a single zero-allocation streaming pass.
pub fn service_request_ref_digest_and_signed_len(
    request: &ServiceRequestRef<'_>,
) -> Result<([u8; SHA3_256_LEN], usize), TvcError> {
    struct CountingHashWriter {
        hasher: HashWriter,
        len: usize,
    }
    impl Write for CountingHashWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.hasher.write_all(buf)?;
            self.len += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let unsigned = ServiceRequestRef {
        version: request.version,
        client_response_public_key: request.client_response_public_key,
        operation: request.operation.without_signature(),
    };
    let mut writer = CountingHashWriter {
        hasher: HashWriter::new(SERVICE_REQUEST_DIGEST_DOMAIN),
        len: 0,
    };
    write_service_request_ref_jcs(&mut writer, &unsigned)?;
    let signed_len = match unsigned.operation {
        ServiceOperationRef::EncryptionKeys { .. } => writer.len,
        ServiceOperationRef::Decrypt { .. } | ServiceOperationRef::Export { .. } => {
            writer.len + SIGNATURE_FIELD_JCS_LEN
        }
    };
    Ok((writer.hasher.finalize(), signed_len))
}

/// Streams a [`ServiceRequest`] in exact RFC 8785 canonical JSON.
pub fn write_service_request_jcs(
    out: &mut impl Write,
    request: &ServiceRequest,
    include_signature: bool,
) -> Result<(), TvcError> {
    let borrowed = borrow_service_request(request, include_signature);
    write_service_request_ref_jcs_impl(out, &borrowed, &mut |_| {})
}

fn borrow_service_request(
    request: &ServiceRequest,
    include_signature: bool,
) -> ServiceRequestRef<'_> {
    ServiceRequestRef {
        version: request.version,
        client_response_public_key: &request.client_response_public_key,
        operation: match &request.operation {
            ServiceOperation::EncryptionKeys { recipients } => {
                ServiceOperationRef::EncryptionKeys { recipients }
            }
            ServiceOperation::Decrypt {
                signer,
                signature,
                items,
                grant,
            } => ServiceOperationRef::Decrypt {
                signer,
                signature: include_signature.then_some(signature.as_slice()),
                items,
                grant: grant.as_deref(),
            },
            ServiceOperation::Export { owner, signature } => ServiceOperationRef::Export {
                owner,
                signature: include_signature.then_some(signature.as_slice()),
            },
        },
    }
}

fn write_signature_field_jcs<W: Write>(
    out: &mut W,
    signature: Option<&[u8]>,
    on_signature_boundary: &mut impl FnMut(&W),
) -> Result<(), TvcError> {
    let Some(signature) = signature else {
        return Ok(());
    };
    on_signature_boundary(out);
    write_raw(out, br#","signature":""#)?;
    write_lower_hex_to(out, signature)?;
    write_raw(out, br#"""#)?;
    on_signature_boundary(out);
    Ok(())
}

fn write_service_request_ref_jcs_impl<W: Write>(
    out: &mut W,
    request: &ServiceRequestRef<'_>,
    on_signature_boundary: &mut impl FnMut(&W),
) -> Result<(), TvcError> {
    write_raw(out, br#"{"client_response_public_key":""#)?;
    write_lower_hex_to(out, request.client_response_public_key)?;
    write_raw(out, br#"","operation":{"#)?;
    match request.operation {
        ServiceOperationRef::EncryptionKeys { recipients } => {
            write_raw(out, br#""recipients":"#)?;
            write_list_jcs(out, recipients, |out, recipient| {
                write_raw(out, br#"{"address":"#)?;
                write_json_str_to(out, &recipient.address)?;
                write_raw(out, br#","tag":""#)?;
                write_lower_hex_to(out, &recipient.tag)?;
                write_raw(out, br#""}"#)
            })?;
            write_raw(out, br#","type":"EncryptionKeys""#)?;
        }
        ServiceOperationRef::Decrypt {
            signer,
            signature,
            items,
            grant,
        } => {
            if let Some(grant) = grant {
                write_raw(out, br#""grant":"#)?;
                write_view_grant_jcs(out, grant, true)?;
                write_raw(out, b",")?;
            }
            write_raw(out, br#""items":["#)?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    write_raw(out, b",")?;
                }
                write_decrypt_item_jcs(out, item)?;
            }
            write_raw(out, b"]")?;
            write_signature_field_jcs(out, signature, on_signature_boundary)?;
            write_raw(out, br#","signer":"#)?;
            write_json_str_to(out, signer)?;
            write_raw(out, br#","type":"Decrypt""#)?;
        }
        ServiceOperationRef::Export { owner, signature } => {
            write_raw(out, br#""owner":"#)?;
            write_json_str_to(out, owner)?;
            write_signature_field_jcs(out, signature, on_signature_boundary)?;
            write_raw(out, br#","type":"Export""#)?;
        }
    }
    write_raw(out, br#"},"version":"#)?;
    write_decimal_u64_to(out, u64::from(request.version))?;
    write_raw(out, b"}")
}

/// Streams an [`EncryptedRequest`] in exact RFC 8785 canonical JSON without intermediate
/// DOM or hex-string allocations.
pub fn write_encrypted_request_jcs(
    out: &mut impl Write,
    request: &EncryptedRequest,
) -> Result<(), TvcError> {
    write_raw(out, br#"{"ciphertext":""#)?;
    write_lower_hex_to(out, &request.ciphertext)?;
    write_raw(out, br#""}"#)
}

/// Streams an [`EncryptedResponse`] in exact RFC 8785 canonical JSON without intermediate
/// DOM or hex-string allocations.
pub fn write_encrypted_response_jcs(
    out: &mut impl Write,
    response: &EncryptedResponse,
) -> Result<(), TvcError> {
    write_raw(out, br#"{"encrypted_result":""#)?;
    write_lower_hex_to(out, &response.encrypted_result)?;
    write_raw(out, br#"","tvc_app_proof":{"proof_payload":"#)?;
    write_json_str_to(out, &response.tvc_app_proof.proof_payload)?;
    write_raw(out, br#","public_key":""#)?;
    write_lower_hex_to(out, &response.tvc_app_proof.public_key)?;
    write_raw(out, br#"","scheme":"#)?;
    write_json_str_to(out, &response.tvc_app_proof.scheme)?;
    write_raw(out, br#","signature":""#)?;
    write_lower_hex_to(out, &response.tvc_app_proof.signature)?;
    write_raw(out, br#""}}"#)
}

/// Parses a `RequestKeyProofPayload` and refuses any encoding but its canonical one.
pub fn parse_canonical_request_key_proof_payload(
    json: &str,
) -> Result<RequestKeyProofPayload, TvcError> {
    let payload: RequestKeyProofPayload = parse_strict_struct(json)?;
    if jcs_serialize(&payload)? != json {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    Ok(payload)
}

/// Streams an [`OperationProofPayload`] in exact RFC 8785 canonical JSON without
/// intermediate DOM or hex-string allocations.
pub fn write_operation_proof_payload_jcs(
    out: &mut impl Write,
    payload: &OperationProofPayload,
) -> Result<(), TvcError> {
    write_raw(out, br#"{"operation":""#)?;
    write_raw(out, payload.operation.as_str().as_bytes())?;
    write_raw(out, br#"","request_digest":""#)?;
    write_lower_hex_to(out, &payload.request_digest)?;
    write_raw(out, br#"","result_digest":""#)?;
    write_lower_hex_to(out, &payload.result_digest)?;
    write_raw(out, br#"","timestampMs":""#)?;
    write_decimal_u64_to(out, payload.timestamp_ms)?;
    write_raw(out, br#"","type":"#)?;
    write_json_str_to(out, &payload.r#type)?;
    write_raw(out, b"}")
}

/// Parses a canonical `OperationProofPayload` without allocating a `serde_json::Value` DOM
/// and verifies exact RFC 8785 byte equality by streaming.
pub fn parse_canonical_operation_proof_payload(
    json: &str,
) -> Result<OperationProofPayload, TvcError> {
    let payload: OperationProofPayload = parse_strict_struct(json)?;
    let mut matcher = MatchWriter::new(json);
    write_operation_proof_payload_jcs(&mut matcher, &payload)?;
    if !matcher.is_complete() {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    Ok(payload)
}

/// Parses a canonical `ServiceRequest` without allocating a `serde_json::Value` DOM:
/// enforces the inner byte ceiling, deserializes directly into `ServiceRequest`,
/// verifies exact RFC 8785 byte equality by streaming, and computes `request_digest`
/// directly over the verified canonical slices without re-encoding items.
pub fn parse_canonical_service_request(
    json: &str,
) -> Result<(ServiceRequest, [u8; SHA3_256_LEN]), TvcError> {
    if json.len() > max_inner_len()? {
        return Err(TvcError::new(ErrorCode::RequestTooLarge));
    }
    let request: ServiceRequest = parse_strict_struct(json)?;
    let mut matcher = MatchWriter::new(json);
    let mut sig_bounds = [0usize; 2];
    let mut sig_count = 0usize;
    let total = json.len();
    let borrowed = borrow_service_request(&request, true);
    write_service_request_ref_jcs_impl(&mut matcher, &borrowed, &mut |m| {
        if sig_count < 2 {
            sig_bounds[sig_count] = total - m.remaining_len();
            sig_count += 1;
        }
    })?;
    if !matcher.is_complete() {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    let mut hasher = Sha3_256::new();
    hasher.update(SERVICE_REQUEST_DIGEST_DOMAIN);
    hasher.update([0u8]);
    let bytes = json.as_bytes();
    if sig_count == 2 {
        hasher.update(&bytes[..sig_bounds[0]]);
        hasher.update(&bytes[sig_bounds[1]..]);
    } else {
        hasher.update(bytes);
    }
    Ok((request, hasher.finalize().into()))
}

/// Parses a canonical `ServiceResult` without allocating a `serde_json::Value` DOM
/// and verifies exact RFC 8785 byte equality by streaming.
pub fn parse_canonical_service_result(json: &str) -> Result<ServiceResult, TvcError> {
    let result: ServiceResult = parse_strict_struct(json)?;
    let mut matcher = MatchWriter::new(json);
    write_service_result_jcs(&mut matcher, &result)?;
    if !matcher.is_complete() {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    Ok(result)
}

/// Streams a [`ServiceResult`] in exact RFC 8785 canonical JSON without allocating an
/// intermediate `serde_json::Value` DOM (so writing into a `Zeroizing<Vec<u8>>` leaves
/// no un-zeroized copies of keys or plaintexts on the heap).
pub fn write_service_result_jcs(
    out: &mut impl Write,
    result: &ServiceResult,
) -> Result<(), TvcError> {
    match result {
        ServiceResult::EncryptionKeys(issued) => {
            write_raw(out, br#"{"keys":"#)?;
            write_list_jcs(out, &issued.keys, |out, keys| {
                write_raw(out, br#"{"nullifier_public_key":""#)?;
                write_lower_hex_to(out, &keys.nullifier_public_key)?;
                write_raw(out, br#"","utxo_key":""#)?;
                write_lower_hex_to(out, keys.utxo_key.as_bytes())?;
                write_raw(out, br#""}"#)
            })?;
            write_raw(out, br#","salt":""#)?;
            write_lower_hex_to(out, &issued.salt)?;
            write_raw(out, br#"","type":"EncryptionKeys"}"#)
        }
        ServiceResult::Export { user_seeds } => {
            write_raw(out, br#"{"type":"Export","user_seeds":"#)?;
            write_list_jcs(out, user_seeds, |out, seed| {
                write_raw(out, br#"{"seed_version":"#)?;
                write_decimal_u64_to(out, seed.seed_version.into())?;
                write_raw(out, br#","user_seed":""#)?;
                write_lower_hex_to(out, &seed.user_seed)?;
                write_raw(out, br#""}"#)
            })?;
            write_raw(out, b"}")
        }
        ServiceResult::Decrypt(outputs) => {
            write_raw(out, br#"{"nullifier_secrets":"#)?;
            write_list_jcs(out, &outputs.nullifier_secrets, |out, secret| {
                write_raw(out, br#"{"nullifier_secret":""#)?;
                write_lower_hex_to(out, &secret.nullifier_secret)?;
                write_raw(out, br#"","seed_version":"#)?;
                write_decimal_u64_to(out, secret.seed_version.into())?;
                write_raw(out, b"}")
            })?;
            write_raw(out, br#","plaintexts":["#)?;
            for (i, plaintext) in outputs.plaintexts.iter().enumerate() {
                if i > 0 {
                    write_raw(out, b",")?;
                }
                write_raw(out, b"\"")?;
                write_lower_hex_to(out, plaintext)?;
                write_raw(out, b"\"")?;
            }
            write_raw(out, br#"],"type":"Decrypt"}"#)
        }
    }
}

/// `H(SERVICE_REQUEST_DIGEST_DOMAIN, JCS(request))`, without the operation's signature.
pub fn service_request_digest(request: &ServiceRequest) -> Result<[u8; SHA3_256_LEN], TvcError> {
    let mut hasher = HashWriter::new(SERVICE_REQUEST_DIGEST_DOMAIN);
    write_service_request_jcs(&mut hasher, request, false)?;
    Ok(hasher.finalize())
}

/// What an owner signs for one `Decrypt`: a Solana off-chain message v0 with one signer.
pub fn decrypt_message(
    signer: &[u8; ADDRESS_LEN],
    network: Network,
    request_digest: &[u8; SHA3_256_LEN],
) -> Vec<u8> {
    let payload = format!(
        "{DECRYPT_LABEL}/{network}/{}",
        encode_lower_hex(request_digest)
    );
    offchain_message(DECRYPT_LABEL, signer, &payload)
}

/// What an owner signs for one `Export`: a Solana off-chain message v0 with one signer.
pub fn export_message(
    owner: &[u8; ADDRESS_LEN],
    network: Network,
    request_digest: &[u8; SHA3_256_LEN],
) -> Vec<u8> {
    let payload = format!(
        "{EXPORT_WARNING} {EXPORT_LABEL}/{network}/{}",
        encode_lower_hex(request_digest)
    );
    offchain_message(EXPORT_LABEL, owner, &payload)
}

/// `H(VIEW_GRANT_DIGEST_DOMAIN, JCS(grant))`, without the owner's signature.
pub fn view_grant_digest(grant: &ViewGrant) -> Result<[u8; SHA3_256_LEN], TvcError> {
    let mut hasher = HashWriter::new(VIEW_GRANT_DIGEST_DOMAIN);
    write_view_grant_jcs(&mut hasher, grant, false)?;
    Ok(hasher.finalize())
}

/// What the owner signs for a view grant: a Solana off-chain message v0 with one signer.
pub fn view_grant_message(owner: &[u8; ADDRESS_LEN], grant_digest: &[u8; SHA3_256_LEN]) -> Vec<u8> {
    let payload = format!("{VIEW_GRANT_LABEL}/{}", encode_lower_hex(grant_digest));
    offchain_message(VIEW_GRANT_LABEL, owner, &payload)
}

/// Accept 1 to [`MAX_KEY_RECIPIENTS`] recipients, with no address and tag repeated.
pub fn accept_key_recipients(recipients: &[KeyRecipient]) -> Result<(), TvcError> {
    let distinct: HashSet<_> = recipients.iter().collect();
    if recipients.is_empty()
        || recipients.len() > MAX_KEY_RECIPIENTS
        || distinct.len() != recipients.len()
    {
        return Err(TvcError::new(ErrorCode::InvalidRecipients));
    }
    Ok(())
}

/// Accept `now_ms` inside `[not_before_ms, expiry_ms)` when the span is at most [`MAX_VIEW_GRANT_MS`].
pub fn accept_view_grant_window(
    not_before_ms: u64,
    expiry_ms: u64,
    now_ms: u64,
) -> Result<(), TvcError> {
    let Some(span) = expiry_ms.checked_sub(not_before_ms) else {
        return Err(TvcError::new(ErrorCode::ExpiredRequest));
    };
    if span == 0 || span > MAX_VIEW_GRANT_MS || now_ms < not_before_ms || now_ms >= expiry_ms {
        return Err(TvcError::new(ErrorCode::ExpiredRequest));
    }
    Ok(())
}

fn offchain_message(label: &str, signer: &[u8; ADDRESS_LEN], payload: &str) -> Vec<u8> {
    // Solana off-chain message v0, UTF-8 format, 1 signer.
    let length = u16::try_from(payload.len()).expect("the payload is short");
    let mut message = Vec::with_capacity(85 + payload.len());
    message.extend_from_slice(b"\xffsolana offchain");
    message.push(0); // version v0
    message.extend_from_slice(&Sha3_256::digest(label.as_bytes()));
    message.push(0); // UTF-8 format
    message.push(1); // signer count
    message.extend_from_slice(signer);
    message.extend_from_slice(&length.to_le_bytes());
    message.extend_from_slice(payload.as_bytes());
    message
}
