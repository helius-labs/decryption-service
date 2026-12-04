//! Canonical JSON writers and parsers, body sizing, digests, and off-chain messages.

use std::io::Write;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::{
    DecryptItem, EncryptedRequest, EncryptedResponse, Network, OperationKind,
    OperationProofPayload, ServiceOperation, ServiceRequest, ServiceResult, ViewGrant, ADDRESS_LEN,
    DECRYPT_LABEL, ED25519_SIGNATURE_LEN, MAX_VIEW_GRANT_MS, SERVICE_REQUEST_DIGEST_DOMAIN,
    VIEW_GRANT_DIGEST_DOMAIN, VIEW_GRANT_LABEL,
};
use crate::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, QOS_ENVELOPE_OVERHEAD, SHA256_LEN,
};
use crate::encoding::{
    encode_lower_hex, parse_strict_struct, write_decimal_u64_to, write_json_str_to,
    write_lower_hex_to, HashWriter, MatchWriter,
};
use crate::error::{ErrorCode, TvcError};

/// Bytes of a QOS frame around `plaintext_len` bytes.
pub fn qos_frame_len(plaintext_len: usize) -> usize {
    plaintext_len + QOS_ENVELOPE_OVERHEAD
}

/// HTTP body of an `EncryptedRequest` whose ciphertext is a QOS frame of `inner_len`.
pub fn encrypted_request_http_len(
    inner_len: usize,
    quorum_key_id: &str,
    quorum_key_epoch: u64,
) -> Result<usize, TvcError> {
    let empty = EncryptedRequest {
        version: API_VERSION,
        quorum_key_id: quorum_key_id.to_owned(),
        quorum_key_epoch,
        ciphertext: Vec::new(),
    };
    let mut wrapper_buf = Vec::with_capacity(96 + quorum_key_id.len());
    write_encrypted_request_jcs(&mut wrapper_buf, &empty)?;
    let wrapper = wrapper_buf.len();
    let hex_len = qos_frame_len(inner_len)
        .checked_mul(2)
        .ok_or_else(|| TvcError::new(ErrorCode::RequestTooLarge))?;
    wrapper
        .checked_add(hex_len)
        .ok_or_else(|| TvcError::new(ErrorCode::RequestTooLarge))
}

/// Largest canonical inner JSON whose encrypted HTTP body can fit in the cap.
///
/// Uses the shortest possible wrapper, so it never rejects a request whose body fits; the
/// HTTP body limit is the exact bound.
pub fn max_inner_len() -> Result<usize, TvcError> {
    static LEN: OnceLock<usize> = OnceLock::new();
    if let Some(len) = LEN.get() {
        return Ok(*len);
    }
    let wrapper = encrypted_request_http_len(0, "", 0)?;
    let cap = usize::try_from(MAX_ENCRYPTED_REQUEST_BYTES).expect("the body cap fits in usize");
    let len = cap.saturating_sub(wrapper) / 2;
    Ok(*LEN.get_or_init(|| len))
}

#[inline]
fn write_raw(out: &mut impl Write, bytes: &[u8]) -> Result<(), TvcError> {
    out.write_all(bytes)
        .map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))
}

fn write_decrypt_item_jcs(out: &mut impl Write, item: &DecryptItem) -> Result<(), TvcError> {
    write_raw(out, br#"{"ciphertext":""#)?;
    write_lower_hex_to(out, &item.ciphertext)?;
    write_raw(out, br#"","ephemeral_viewing_public_key":""#)?;
    write_lower_hex_to(out, &item.ephemeral_viewing_public_key)?;
    write_raw(out, br#"","kdf":""#)?;
    write_raw(out, item.kdf.as_str().as_bytes())?;
    write_raw(out, br#"","label":""#)?;
    write_raw(out, item.label.as_str().as_bytes())?;
    write_raw(out, br#"","salt":""#)?;
    write_lower_hex_to(out, &item.salt)?;
    write_raw(out, br#"","slot_index":""#)?;
    write_decimal_u64_to(out, item.slot_index)?;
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
    write_raw(out, br#","quorum_key_epoch":""#)?;
    write_decimal_u64_to(out, grant.quorum_key_epoch)?;
    write_raw(out, br#"","quorum_key_id":"#)?;
    write_json_str_to(out, &grant.quorum_key_id)?;
    if include_signature {
        write_raw(out, br#","signature":""#)?;
        write_lower_hex_to(out, &grant.signature)?;
        write_raw(out, br#""}"#)
    } else {
        write_raw(out, b"}")
    }
}

/// Borrowed view of a [`ServiceOperation`] for JCS streaming and hashing.
pub enum ServiceOperationRef<'a> {
    PublicKeys {
        address: &'a str,
    },
    Decrypt {
        signer: &'a str,
        signature: Option<&'a [u8; ED25519_SIGNATURE_LEN]>,
        items: &'a [DecryptItem],
        grant: Option<&'a ViewGrant>,
    },
}

impl ServiceOperationRef<'_> {
    pub fn kind(&self) -> OperationKind {
        match self {
            Self::PublicKeys { .. } => OperationKind::ServicePublicKeys,
            Self::Decrypt { .. } => OperationKind::ServiceDecrypt,
        }
    }
}

/// Borrowed view of a [`ServiceRequest`] for JCS streaming and hashing.
pub struct ServiceRequestRef<'a> {
    pub version: u8,
    pub request_id: &'a [u8; SHA256_LEN],
    pub quorum_key_id: &'a str,
    pub quorum_key_epoch: u64,
    pub client_response_public_key: &'a [u8],
    pub operation: ServiceOperationRef<'a>,
}

/// Exact byte length of `,"signature":"<128 lowercase hex>"` in canonical `Decrypt` JSON.
const DECRYPT_SIGNATURE_FIELD_JCS_LEN: usize = 15 + ED25519_SIGNATURE_LEN * 2;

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
) -> Result<([u8; SHA256_LEN], usize), TvcError> {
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
        request_id: request.request_id,
        quorum_key_id: request.quorum_key_id,
        quorum_key_epoch: request.quorum_key_epoch,
        client_response_public_key: request.client_response_public_key,
        operation: match request.operation {
            ServiceOperationRef::PublicKeys { address } => {
                ServiceOperationRef::PublicKeys { address }
            }
            ServiceOperationRef::Decrypt {
                signer,
                items,
                grant,
                ..
            } => ServiceOperationRef::Decrypt {
                signer,
                signature: None,
                items,
                grant,
            },
        },
    };
    let mut writer = CountingHashWriter {
        hasher: HashWriter::new(SERVICE_REQUEST_DIGEST_DOMAIN),
        len: 0,
    };
    write_service_request_ref_jcs(&mut writer, &unsigned)?;
    let signed_len = match unsigned.operation {
        ServiceOperationRef::PublicKeys { .. } => writer.len,
        ServiceOperationRef::Decrypt { .. } => writer.len + DECRYPT_SIGNATURE_FIELD_JCS_LEN,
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
        request_id: &request.request_id,
        quorum_key_id: &request.quorum_key_id,
        quorum_key_epoch: request.quorum_key_epoch,
        client_response_public_key: &request.client_response_public_key,
        operation: match &request.operation {
            ServiceOperation::PublicKeys { address } => ServiceOperationRef::PublicKeys { address },
            ServiceOperation::Decrypt {
                signer,
                signature,
                items,
                grant,
            } => ServiceOperationRef::Decrypt {
                signer,
                signature: include_signature.then_some(signature),
                items,
                grant: grant.as_deref(),
            },
        },
    }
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
        ServiceOperationRef::PublicKeys { address } => {
            write_raw(out, br#""address":"#)?;
            write_json_str_to(out, address)?;
            write_raw(out, br#","type":"PublicKeys""#)?;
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
            if let Some(signature) = signature {
                on_signature_boundary(out);
                write_raw(out, br#","signature":""#)?;
                write_lower_hex_to(out, signature)?;
                write_raw(out, br#"""#)?;
                on_signature_boundary(out);
            }
            write_raw(out, br#","signer":"#)?;
            write_json_str_to(out, signer)?;
            write_raw(out, br#","type":"Decrypt""#)?;
        }
    }
    write_raw(out, br#"},"quorum_key_epoch":""#)?;
    write_decimal_u64_to(out, request.quorum_key_epoch)?;
    write_raw(out, br#"","quorum_key_id":"#)?;
    write_json_str_to(out, request.quorum_key_id)?;
    write_raw(out, br#","request_id":""#)?;
    write_lower_hex_to(out, request.request_id)?;
    write_raw(out, br#"","version":"#)?;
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
    write_raw(out, br#"","quorum_key_epoch":""#)?;
    write_decimal_u64_to(out, request.quorum_key_epoch)?;
    write_raw(out, br#"","quorum_key_id":"#)?;
    write_json_str_to(out, &request.quorum_key_id)?;
    write_raw(out, br#","version":"#)?;
    write_decimal_u64_to(out, u64::from(request.version))?;
    write_raw(out, b"}")
}

/// Streams an [`EncryptedResponse`] in exact RFC 8785 canonical JSON without intermediate
/// DOM or hex-string allocations.
pub fn write_encrypted_response_jcs(
    out: &mut impl Write,
    response: &EncryptedResponse,
) -> Result<(), TvcError> {
    write_raw(out, br#"{"encrypted_result":""#)?;
    write_lower_hex_to(out, &response.encrypted_result)?;
    write_raw(out, br#"","request_id":""#)?;
    write_lower_hex_to(out, &response.request_id)?;
    write_raw(out, br#"","tvc_app_proof":{"proof_payload":"#)?;
    write_json_str_to(out, &response.tvc_app_proof.proof_payload)?;
    write_raw(out, br#","public_key":""#)?;
    write_lower_hex_to(out, &response.tvc_app_proof.public_key)?;
    write_raw(out, br#"","scheme":"#)?;
    write_json_str_to(out, &response.tvc_app_proof.scheme)?;
    write_raw(out, br#","signature":""#)?;
    write_lower_hex_to(out, &response.tvc_app_proof.signature)?;
    write_raw(out, br#""},"version":"#)?;
    write_decimal_u64_to(out, u64::from(response.version))?;
    write_raw(out, b"}")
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
    write_raw(out, br#"","request_id":""#)?;
    write_lower_hex_to(out, &payload.request_id)?;
    write_raw(out, br#"","result_digest":""#)?;
    write_lower_hex_to(out, &payload.result_digest)?;
    write_raw(out, br#"","timestampMs":""#)?;
    write_decimal_u64_to(out, payload.timestamp_ms)?;
    write_raw(out, br#"","type":"#)?;
    write_json_str_to(out, &payload.r#type)?;
    write_raw(out, br#","version":"#)?;
    write_decimal_u64_to(out, u64::from(payload.version))?;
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
) -> Result<(ServiceRequest, [u8; SHA256_LEN]), TvcError> {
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
    let mut hasher = Sha256::new();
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
/// no un-zeroized copies of `nullifier_secret` or plaintexts on the heap).
pub fn write_service_result_jcs(
    out: &mut impl Write,
    result: &ServiceResult,
) -> Result<(), TvcError> {
    match result {
        ServiceResult::PublicKeys {
            viewing_public_key,
            nullifier_public_key,
        } => {
            write_raw(out, br#"{"nullifier_public_key":""#)?;
            write_lower_hex_to(out, nullifier_public_key)?;
            write_raw(out, br#"","type":"PublicKeys","viewing_public_key":""#)?;
            write_lower_hex_to(out, viewing_public_key)?;
            write_raw(out, br#""}"#)
        }
        ServiceResult::Decrypt(outputs) => {
            write_raw(out, br#"{"nullifier_secret":""#)?;
            write_lower_hex_to(out, &outputs.nullifier_secret)?;
            write_raw(out, br#"","plaintexts":["#)?;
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

/// `H(SERVICE_REQUEST_DIGEST_DOMAIN, JCS(request))`, without a `Decrypt`'s signature.
pub fn service_request_digest(request: &ServiceRequest) -> Result<[u8; SHA256_LEN], TvcError> {
    let mut hasher = HashWriter::new(SERVICE_REQUEST_DIGEST_DOMAIN);
    write_service_request_jcs(&mut hasher, request, false)?;
    Ok(hasher.finalize())
}

/// What an owner signs for one `Decrypt`: a Solana off-chain message v0 with one signer.
pub fn decrypt_message(
    signer: &[u8; ADDRESS_LEN],
    network: Network,
    request_digest: &[u8; SHA256_LEN],
) -> Vec<u8> {
    let payload = format!(
        "{DECRYPT_LABEL}/{network}/{}",
        encode_lower_hex(request_digest)
    );
    offchain_message(DECRYPT_LABEL, signer, &payload)
}

/// `H(VIEW_GRANT_DIGEST_DOMAIN, JCS(grant))`, without the owner's signature.
pub fn view_grant_digest(grant: &ViewGrant) -> Result<[u8; SHA256_LEN], TvcError> {
    let mut hasher = HashWriter::new(VIEW_GRANT_DIGEST_DOMAIN);
    write_view_grant_jcs(&mut hasher, grant, false)?;
    Ok(hasher.finalize())
}

/// What the owner signs for a view grant: a Solana off-chain message v0 with one signer.
pub fn view_grant_message(owner: &[u8; ADDRESS_LEN], grant_digest: &[u8; SHA256_LEN]) -> Vec<u8> {
    let payload = format!("{VIEW_GRANT_LABEL}/{}", encode_lower_hex(grant_digest));
    offchain_message(VIEW_GRANT_LABEL, owner, &payload)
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
    message.extend_from_slice(&Sha256::digest(label.as_bytes()));
    message.push(0); // UTF-8 format
    message.push(1); // signer count
    message.extend_from_slice(signer);
    message.extend_from_slice(&length.to_le_bytes());
    message.extend_from_slice(payload.as_bytes());
    message
}
