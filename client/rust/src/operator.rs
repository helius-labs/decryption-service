//! Checks of a live endpoint for workspace operator tooling (`xtask`).

use serde::Deserialize;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::encoding::parse_strict_struct;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::frame::FramePublicKey;
use spr_decryption_wire::protocol::{
    parse_canonical_request_key_proof_payload, AppProof, KeyRecipient, REQUEST_KEY_PROOF_TYPE,
    TAG_LEN,
};
use spr_decryption_wire::trust::NetworkTrust;

pub use crate::attestation::ManifestTrust;
use crate::attestation::{aws_root_der, now_ms, verify_boot_proof};
use crate::client::exchange::{
    decode_boot_proof, fetch_encryption_keys, ExchangeClient, WireBootProof,
};
use crate::connection::{
    join, require_https_origin, verify_app_signature, ReqwestTransport, Session, Transport,
};
use crate::ClientError;

/// Room for the request key, its App Proof and a Boot Proof.
const REQUEST_KEY_HTTP_LIMIT: usize = 1024 * 1024;

/// Ed25519 basepoint B (compressed Edwards Y, prime order l) — valid, on-curve, non-weak.
pub(crate) const PROBE_ADDRESS_ED25519: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// A request key an attested replica signed, and the hash of the manifest that replica runs, for
/// the caller to compare with the deployment it expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestedRequestKey {
    pub request_public_key: Vec<u8>,
    pub manifest_hash: [u8; SHA256_LEN],
}

/// Gets `<endpoint>/v1/decryption/request-key` from an enclave and verifies the answer: the Boot
/// Proof for a manifest `trust` accepts, and an App Proof over the key by the attested replica.
pub fn fetch_request_key(
    endpoint: &str,
    trust: ManifestTrust<'_>,
    transport: &ReqwestTransport,
) -> Result<AttestedRequestKey, ClientError> {
    require_https_origin(endpoint)?;
    let url = join(endpoint, "/v1/decryption/request-key");
    let body = transport.get(&url, REQUEST_KEY_HTTP_LIMIT)?;
    verify_request_key(&aws_root_der()?, &body, trust, now_ms())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestKeyAnswer {
    app_proof: AppProof,
    boot_proof: WireBootProof,
}

pub(crate) fn verify_request_key(
    root_der: &[u8],
    body: &[u8],
    trust: ManifestTrust<'_>,
    now_ms: u64,
) -> Result<AttestedRequestKey, ClientError> {
    let text =
        std::str::from_utf8(body).map_err(|_| TvcError::new(ErrorCode::InvalidCanonicalJson))?;
    let answer: RequestKeyAnswer = parse_strict_struct(text)?;
    let boot = decode_boot_proof(&answer.boot_proof)
        .ok_or(TvcError::new(ErrorCode::BootProofUnverified))?;
    let app_proof_key = verify_app_signature(&answer.app_proof)?;
    let verified = verify_boot_proof(root_der, &app_proof_key, &boot, trust, now_ms)?;
    let payload = parse_canonical_request_key_proof_payload(&answer.app_proof.proof_payload)?;
    if payload.r#type != REQUEST_KEY_PROOF_TYPE {
        return Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into());
    }
    FramePublicKey::from_bytes(&payload.request_public_key)?;
    Ok(AttestedRequestKey {
        request_public_key: payload.request_public_key,
        manifest_hash: verified.manifest_hash,
    })
}

/// Posts one `EncryptionKeys` probe to `POST <endpoint>/v1/decryption/operations` with no API key
/// and verifies the reply exactly as a client pinned to `trust` does: Boot Proof, App Proof, and
/// a result only a holder of the pinned request key could have produced. Returns the hash of the
/// manifest the replica runs, for the caller to compare with the deployment it expects.
pub fn verify_live_replica(
    endpoint: &str,
    trust: &NetworkTrust,
    transport: &dyn Transport,
) -> Result<[u8; SHA256_LEN], ClientError> {
    require_https_origin(endpoint)?;
    probe(
        &Session::new(trust.clone(), endpoint.to_owned())?,
        transport,
    )
}

pub(crate) fn probe(
    session: &Session,
    transport: &dyn Transport,
) -> Result<[u8; SHA256_LEN], ClientError> {
    let client = ExchangeClient {
        session,
        transport,
        api_key: None,
    };
    let recipient = KeyRecipient {
        address: bs58::encode(PROBE_ADDRESS_ED25519).into_string(),
        tag: [0; TAG_LEN],
    };
    fetch_encryption_keys(client, &[recipient]).map(|(_, manifest_hash)| manifest_hash)
}
