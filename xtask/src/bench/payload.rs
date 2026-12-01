//! Target discovery, pre-flight E2E cryptographic verification, and pre-encrypted
//! zero-copy request pools for TVC capacity benchmarking.
//!
//! Because `decryption-service` is stateless (no replay cache on `request_id`),
//! pre-encrypting one canonical wire body per operation shape eliminates
//! client-side crypto overhead during load generation while executing 100% of
//! real enclave work (QOS P-256 ECIES open, RFC 8785 validation, Ed25519
//! verification, HKDF key derivation, X25519 + HKDF-SHA256 + AES-256-CTR
//! decryption, response encryption, and P-256 App Proof signing).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use qos_p256::encrypt::{P256EncryptPair, P256EncryptPublic};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use spr_decryption_wire::constants::{
    API_VERSION, EMPTY_RECIPIENT_CIPHERTEXT_LEN, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN,
    SHA256_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::verify_p256_message;
use spr_decryption_wire::decryption_service::{
    decrypt_message, service_request_digest, ServiceOperation, ServiceRequest, ServiceResult,
    ADDRESS_LEN, SERVICE_PROOF_TYPE,
};
use spr_decryption_wire::digest::result_digest;
use spr_decryption_wire::encoding::{is_rfc8785, jcs_serialize, parse_strict_json};
use spr_decryption_wire::types::{
    AppProof, DecryptItem, DecryptLabel, EncryptedRequest, EncryptedResponse, KdfMode, Network,
    OperationProofPayload, ReleasePolicy, ServiceInfo, SignedReleasePolicy,
};
use spr_keypair::viewing_key::Salt;
use spr_keypair::{ViewingKey, X25519Pubkey};

use super::RouteKind;

/// Canonical sequential benchmark operation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OpKind {
    Health,
    GetPubkey,
    Decrypt1,
    Decrypt10,
    Decrypt100,
    Decrypt500,
    Decrypt1000,
    Decrypt5000,
    Decrypt10000,
}

impl OpKind {
    pub(crate) const ALL_BASE: [Self; 9] = [
        Self::Health,
        Self::GetPubkey,
        Self::Decrypt1,
        Self::Decrypt10,
        Self::Decrypt100,
        Self::Decrypt500,
        Self::Decrypt1000,
        Self::Decrypt5000,
        Self::Decrypt10000,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Health => "health",
            Self::GetPubkey => "get_pubkey",
            Self::Decrypt1 => "decrypt_1",
            Self::Decrypt10 => "decrypt_10",
            Self::Decrypt100 => "decrypt_100",
            Self::Decrypt500 => "decrypt_500",
            Self::Decrypt1000 => "decrypt_1000",
            Self::Decrypt5000 => "decrypt_5000",
            Self::Decrypt10000 => "decrypt_10000",
        }
    }

    pub(crate) const fn utxo_count(self) -> usize {
        match self {
            Self::Health | Self::GetPubkey => 0,
            Self::Decrypt1 => 1,
            Self::Decrypt10 => 10,
            Self::Decrypt100 => 100,
            Self::Decrypt500 => 500,
            Self::Decrypt1000 => 1_000,
            Self::Decrypt5000 => 5_000,
            Self::Decrypt10000 => 10_000,
        }
    }

    pub(crate) const fn is_get(self) -> bool {
        matches!(self, Self::Health)
    }

    pub(crate) fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "health" => Ok(Self::Health),
            "get_pubkey" | "pubkey" | "public_keys" => Ok(Self::GetPubkey),
            "decrypt_1" | "1" => Ok(Self::Decrypt1),
            "decrypt_10" | "10" => Ok(Self::Decrypt10),
            "decrypt_100" | "100" => Ok(Self::Decrypt100),
            "decrypt_500" | "500" => Ok(Self::Decrypt500),
            "decrypt_1000" | "1000" | "decrypt_1k" => Ok(Self::Decrypt1000),
            "decrypt_5000" | "5000" | "decrypt_5k" => Ok(Self::Decrypt5000),
            "decrypt_10000" | "10000" | "decrypt_10k" => Ok(Self::Decrypt10000),
            other => bail!("unknown op '{other}'"),
        }
    }
}

/// Discovered or policy-supplied target metadata needed to encrypt requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TargetMetadata {
    pub(crate) endpoint: String,
    pub(crate) route: String,
    pub(crate) network: Network,
    pub(crate) release_id: Option<String>,
    pub(crate) quorum_key_id: String,
    pub(crate) quorum_key_epoch: u64,
    pub(crate) max_encrypted_request_bytes: u64,
    pub(crate) max_encrypted_response_bytes: u64,
    #[serde(skip)]
    pub(crate) quorum_public_key: Vec<u8>,
}

/// Pre-built wire request for one benchmark operation.
#[derive(Debug, Clone)]
pub(crate) struct PreparedOp {
    pub(crate) body: Bytes,
    pub(crate) request_bytes: usize,
    pub(crate) expected_utxos: usize,
}

/// Collection of pre-encrypted requests verified end-to-end against the target.
pub(crate) struct WorkloadPool {
    pub(crate) target: TargetMetadata,
    pub(crate) preflight_decrypt_response_bytes: usize,
    pub(crate) preflight_pubkey_response_bytes: usize,
    ops: BTreeMap<OpKind, PreparedOp>,
}

impl WorkloadPool {
    pub(crate) fn get(&self, kind: OpKind) -> Result<&PreparedOp> {
        self.ops
            .get(&kind)
            .with_context(|| format!("missing prepared payload for {}", kind.as_str()))
    }
}

/// Wrapper returned by `POST /v1/decryption/operations`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OperatedResponse {
    response: EncryptedResponse,
    #[allow(dead_code)]
    boot_proof: serde_json::Value,
}

/// Wrapper stored in `client/sdk/releases/devnet.json`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DevnetReleasePin {
    release_policy: SignedReleasePolicy,
}

#[derive(Clone)]
pub(crate) struct RequestAuth {
    pub(crate) api_key: Option<String>,
}

impl RequestAuth {
    pub(crate) fn headers(&self, project_id: Option<&str>) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(key) = &self.api_key {
            headers.insert(
                "x-api-key",
                HeaderValue::from_str(key).context("invalid --api-key header value")?,
            );
        }
        if let Some(pid) = project_id {
            headers.insert(
                "x-helius-project-id",
                HeaderValue::from_str(pid).context("invalid project id header value")?,
            );
        }
        Ok(headers)
    }
}

/// Resolves target encryption metadata from either `--policy` or live `GET /v1/info`.
pub(crate) async fn discover_target(
    client: &Client,
    endpoint: &str,
    route: RouteKind,
    policy_path: Option<&Path>,
    auth: &RequestAuth,
) -> Result<TargetMetadata> {
    let endpoint = endpoint.trim_end_matches('/').to_owned();
    if let Some(path) = policy_path {
        let policy = load_policy_file(path)?;
        return Ok(TargetMetadata {
            endpoint,
            route: route.path().to_owned(),
            network: policy.network,
            release_id: None,
            quorum_key_id: policy.quorum_key_id,
            quorum_key_epoch: policy.quorum_key_epoch,
            max_encrypted_request_bytes: u64::from(policy.max_encrypted_request_bytes),
            max_encrypted_response_bytes: u64::from(policy.max_encrypted_response_bytes),
            quorum_public_key: policy.quorum_public_key,
        });
    }

    let url = format!("{endpoint}/v1/info");
    let mut req = client.get(&url);
    if let Some(key) = &auth.api_key {
        req = req.header("x-api-key", key);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("GET {url} failed (pass --policy if endpoint hides /v1/info)"))?;
    let status = resp.status();
    let text = resp.text().await.context("reading /v1/info body")?;
    ensure!(
        status.is_success(),
        "GET {url} returned HTTP {status}: {}",
        truncate_preview(&text)
    );
    let info: ServiceInfo = parse_strict_json(&text).context("parsing /v1/info JSON")?;
    ensure!(
        info.version == API_VERSION,
        "unsupported /v1/info version {}",
        info.version
    );
    ensure!(
        info.quorum_public_key.len() == QOS_P256_PUBLIC_LEN,
        "unexpected quorum_public_key length {}",
        info.quorum_public_key.len()
    );
    Ok(TargetMetadata {
        endpoint,
        route: route.path().to_owned(),
        network: info.network,
        release_id: Some(info.release_id),
        quorum_key_id: info.quorum_key_id,
        quorum_key_epoch: info.quorum_key_epoch,
        max_encrypted_request_bytes: info.max_encrypted_request_bytes,
        max_encrypted_response_bytes: info.max_encrypted_response_bytes,
        quorum_public_key: info.quorum_public_key,
    })
}

fn load_policy_file(path: &Path) -> Result<ReleasePolicy> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading policy file {}", path.display()))?;
    if let Ok(signed) = serde_json::from_str::<SignedReleasePolicy>(&raw) {
        return Ok(signed.policy);
    }
    if let Ok(pin) = serde_json::from_str::<DevnetReleasePin>(&raw) {
        return Ok(pin.release_policy.policy);
    }
    if let Ok(policy) = serde_json::from_str::<ReleasePolicy>(&raw) {
        return Ok(policy);
    }
    bail!(
        "could not parse {} as SignedReleasePolicy, DevnetReleasePin, or ReleasePolicy",
        path.display()
    );
}

/// Runs E2E cryptographic pre-flight (`PublicKeys` + `Decrypt(1)` with full
/// AppProof & plaintext verification) and pre-encrypts every requested op shape.
pub(crate) async fn build_verified_pool(
    client: &Client,
    target: TargetMetadata,
    route: RouteKind,
    auth: &RequestAuth,
    required_ops: &[OpKind],
) -> Result<WorkloadPool> {
    let quorum_encrypt = P256EncryptPublic::from_bytes(
        target
            .quorum_public_key
            .get(..SEC1_UNCOMPRESSED_LEN)
            .context("quorum public key shorter than 65 bytes")?,
    )
    .map_err(|_| anyhow::anyhow!("invalid quorum P-256 encryption public key"))?;

    // Deterministic synthetic bench owner so runs are reproducible and never touch real keys.
    let owner_signing = SigningKey::from_bytes(&[0x5Au8; 32]);
    let owner_bytes: [u8; ADDRESS_LEN] = owner_signing.verifying_key().to_bytes();
    let owner_b58 = bs58::encode(owner_bytes).into_string();

    // Ephemeral P-256 client response keypair used to verify pre-flight replies.
    let response_pair = P256EncryptPair::generate();
    let response_public = response_pair.public_key().to_bytes().into_vec();

    // Step 1: Pre-flight `PublicKeys` to fetch this owner's real viewing pubkey from the enclave.
    let (pubkey_wire, pubkey_req, pubkey_digest) = build_encrypted_request(
        &target,
        &quorum_encrypt,
        &response_public,
        [0x11u8; SHA256_LEN],
        ServiceOperation::PublicKeys {
            address: owner_b58.clone(),
        },
        None,
    )?;

    let (pubkey_result, preflight_pubkey_response_bytes) = PreflightExchange {
        target: &target,
        route,
        auth,
        wire_body: &pubkey_wire,
        request: &pubkey_req,
        request_digest: &pubkey_digest,
        response_pair: &response_pair,
    }
    .send(client)
    .await
    .context("pre-flight PublicKeys failed")?;

    let viewing_pubkey = match pubkey_result {
        ServiceResult::PublicKeys {
            viewing_public_key, ..
        } => X25519Pubkey::from_bytes(viewing_public_key)
            .map_err(|err| anyhow::anyhow!("invalid viewing_public_key from enclave: {err:?}"))?,
        other => bail!("unexpected pre-flight PublicKeys result: {other:?}"),
    };

    // Step 2: Build one canonical 50-byte Transfer ciphertext encrypted to the enclave's viewing pubkey.
    let sender = ViewingKey::new();
    let salt: Salt = [0x42u8; 16];
    let expected_plaintext = vec![0xA5u8; EMPTY_RECIPIENT_CIPHERTEXT_LEN];
    let ciphertext = sender
        .encrypt_slot(&viewing_pubkey, &expected_plaintext, salt, 0)
        .map_err(|err| anyhow::anyhow!("encrypting synthetic transfer ciphertext: {err:?}"))?;
    ensure!(
        ciphertext.len() == EMPTY_RECIPIENT_CIPHERTEXT_LEN,
        "expected {EMPTY_RECIPIENT_CIPHERTEXT_LEN}-byte ciphertext, got {}",
        ciphertext.len()
    );

    let canonical_item = DecryptItem {
        ciphertext,
        ephemeral_viewing_public_key: sender.pubkey().as_bytes().to_vec(),
        salt: salt.to_vec(),
        slot_index: 0,
        label: DecryptLabel::Transfer,
        kdf: KdfMode::HkdfSha256Ctr,
    };

    // Step 3: Pre-flight `Decrypt(1)` and assert the enclave decrypts back the exact 50 bytes.
    let (decrypt1_wire, decrypt1_req, decrypt1_digest) = build_encrypted_request(
        &target,
        &quorum_encrypt,
        &response_public,
        [0x22u8; SHA256_LEN],
        ServiceOperation::Decrypt {
            signer: owner_b58.clone(),
            signature: [0u8; 64],
            items: vec![canonical_item.clone()],
            grant: None,
        },
        Some((&owner_signing, &owner_bytes)),
    )?;

    let (decrypt1_result, preflight_decrypt_response_bytes) = PreflightExchange {
        target: &target,
        route,
        auth,
        wire_body: &decrypt1_wire,
        request: &decrypt1_req,
        request_digest: &decrypt1_digest,
        response_pair: &response_pair,
    }
    .send(client)
    .await
    .context("pre-flight Decrypt(1) failed")?;

    match decrypt1_result {
        ServiceResult::Decrypt(outputs) => {
            ensure!(
                outputs.plaintexts.len() == 1 && outputs.plaintexts[0] == expected_plaintext,
                "pre-flight Decrypt(1) plaintext mismatch (got {} items)",
                outputs.plaintexts.len()
            );
        }
        other => bail!("unexpected pre-flight Decrypt(1) result: {other:?}"),
    }

    // Step 4: Pre-build every requested operation shape once.
    let mut ops = BTreeMap::new();
    for &kind in required_ops {
        if ops.contains_key(&kind) {
            continue;
        }
        let prepared = match kind {
            OpKind::Health => PreparedOp {
                body: Bytes::new(),
                request_bytes: 0,
                expected_utxos: 0,
            },
            OpKind::GetPubkey => {
                let request_bytes = pubkey_wire.len();
                PreparedOp {
                    body: Bytes::from(pubkey_wire.clone().into_bytes()),
                    request_bytes,
                    expected_utxos: 0,
                }
            }
            OpKind::Decrypt1 => {
                let request_bytes = decrypt1_wire.len();
                PreparedOp {
                    body: Bytes::from(decrypt1_wire.clone().into_bytes()),
                    request_bytes,
                    expected_utxos: 1,
                }
            }
            other => {
                let count = other.utxo_count();
                let mut req_id = [0x33u8; SHA256_LEN];
                req_id[..8].copy_from_slice(&(count as u64).to_be_bytes());
                let (wire, _, _) = build_encrypted_request(
                    &target,
                    &quorum_encrypt,
                    &response_public,
                    req_id,
                    ServiceOperation::Decrypt {
                        signer: owner_b58.clone(),
                        signature: [0u8; 64],
                        items: vec![canonical_item.clone(); count],
                        grant: None,
                    },
                    Some((&owner_signing, &owner_bytes)),
                )?;
                let request_bytes = wire.len();
                PreparedOp {
                    body: Bytes::from(wire.into_bytes()),
                    request_bytes,
                    expected_utxos: count,
                }
            }
        };
        ops.insert(kind, prepared);
    }

    Ok(WorkloadPool {
        target,
        preflight_decrypt_response_bytes,
        preflight_pubkey_response_bytes,
        ops,
    })
}

fn build_encrypted_request(
    target: &TargetMetadata,
    quorum_encrypt: &P256EncryptPublic,
    response_public: &[u8],
    request_id: [u8; SHA256_LEN],
    operation: ServiceOperation,
    signer: Option<(&SigningKey, &[u8; ADDRESS_LEN])>,
) -> Result<(String, ServiceRequest, [u8; SHA256_LEN])> {
    let mut request = ServiceRequest {
        version: API_VERSION,
        request_id,
        quorum_key_id: target.quorum_key_id.clone(),
        quorum_key_epoch: target.quorum_key_epoch,
        client_response_public_key: response_public.to_vec(),
        operation,
    };
    let digest = service_request_digest(&request).context("computing service_request_digest")?;
    if let Some((signing_key, owner_bytes)) = signer {
        let message = decrypt_message(owner_bytes, target.network, &digest);
        let sig = signing_key.sign(&message).to_bytes();
        if let ServiceOperation::Decrypt { signature, .. } = &mut request.operation {
            *signature = sig;
        }
    }
    let inner = jcs_serialize(&request).context("serializing inner ServiceRequest")?;
    let ciphertext = quorum_encrypt
        .encrypt(inner.as_bytes())
        .map_err(|_| anyhow::anyhow!("encrypting request to quorum public key"))?;
    let wire = jcs_serialize(&EncryptedRequest {
        version: API_VERSION,
        quorum_key_id: target.quorum_key_id.clone(),
        quorum_key_epoch: target.quorum_key_epoch,
        ciphertext,
    })
    .context("serializing EncryptedRequest")?;
    ensure!(
        wire.len() as u64 <= target.max_encrypted_request_bytes,
        "prepared request ({} bytes) exceeds target max_encrypted_request_bytes ({})",
        wire.len(),
        target.max_encrypted_request_bytes
    );
    Ok((wire, request, digest))
}

struct PreflightExchange<'a> {
    target: &'a TargetMetadata,
    route: RouteKind,
    auth: &'a RequestAuth,
    wire_body: &'a str,
    request: &'a ServiceRequest,
    request_digest: &'a [u8; SHA256_LEN],
    response_pair: &'a P256EncryptPair,
}

impl PreflightExchange<'_> {
    async fn send(self, client: &Client) -> Result<(ServiceResult, usize)> {
        let url = format!("{}{}", self.target.endpoint, self.route.path());
        let headers = self.auth.headers(None)?;
        let resp = client
            .post(&url)
            .headers(headers)
            .body(self.wire_body.to_owned())
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        let status = resp.status();
        let raw = resp.bytes().await.context("reading pre-flight response")?;
        let raw_len = raw.len();
        let text = std::str::from_utf8(&raw).context("pre-flight response is not UTF-8")?;
        ensure!(
            status.is_success(),
            "POST {url} returned HTTP {status}: {}",
            truncate_preview(text)
        );

        let encrypted: EncryptedResponse = match self.route {
            RouteKind::Operations => {
                parse_strict_json(text).context("parsing EncryptedResponse")?
            }
            RouteKind::DecryptionOperations => {
                let wrapped: OperatedResponse =
                    serde_json::from_str(text).context("parsing OperatedResponse")?;
                wrapped.response
            }
        };

        ensure!(
            encrypted.version == API_VERSION && encrypted.request_id == self.request.request_id,
            "pre-flight response version/request_id mismatch"
        );
        verify_app_proof(
            &encrypted.tvc_app_proof,
            self.request,
            self.request_digest,
            &encrypted.encrypted_result,
        )?;

        let plaintext = self
            .response_pair
            .decrypt(&encrypted.encrypted_result)
            .map_err(|_| anyhow::anyhow!("failed to decrypt pre-flight response envelope"))?;
        let plaintext_str =
            std::str::from_utf8(&plaintext).context("decrypted ServiceResult is not UTF-8")?;
        let result: ServiceResult =
            parse_strict_json(plaintext_str).context("parsing decrypted ServiceResult")?;
        Ok((result, raw_len))
    }
}

fn verify_app_proof(
    proof: &AppProof,
    request: &ServiceRequest,
    request_digest: &[u8; SHA256_LEN],
    encrypted_result: &[u8],
) -> Result<()> {
    ensure!(
        proof.scheme == TVC_APP_PROOF_SCHEME,
        "unexpected AppProof scheme '{}'",
        proof.scheme
    );
    ensure!(
        is_rfc8785(&proof.proof_payload),
        "AppProof proof_payload is not RFC 8785 canonical JSON"
    );
    ensure!(
        proof.public_key.len() == QOS_P256_PUBLIC_LEN,
        "unexpected AppProof public_key length {}",
        proof.public_key.len()
    );
    verify_p256_message(
        &proof.public_key[SEC1_UNCOMPRESSED_LEN..],
        proof.proof_payload.as_bytes(),
        &proof.signature,
    )
    .map_err(|err| anyhow::anyhow!("AppProof P-256 signature verification failed: {err}"))?;

    let payload: OperationProofPayload =
        parse_strict_json(&proof.proof_payload).context("parsing OperationProofPayload")?;
    ensure!(
        payload.r#type == SERVICE_PROOF_TYPE
            && payload.version == API_VERSION
            && payload.request_id == request.request_id
            && payload.request_digest == *request_digest
            && payload.result_digest == result_digest(encrypted_result)
            && payload.operation == request.operation.kind(),
        "AppProof payload bindings do not match request/result"
    );
    Ok(())
}

pub(crate) fn truncate_preview(text: &str) -> String {
    const LIMIT: usize = 240;
    if text.len() <= LIMIT {
        text.to_owned()
    } else {
        format!("{}...", &text[..LIMIT])
    }
}
