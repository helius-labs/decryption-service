//! Separated HTTP servers for `spr-qos-hostd`:
//!
//! 1. **Boot Proof Router (`boot_proof_router`)** — read-only, gateway-facing:
//!    - `GET /health`
//!    - `GET /internal/boot-proof`
//!    - `GET /internal/boot-proof/{ephemeral_key_hex}`
//!
//!    **Never** exposes enclave control operations (`BootStandard`, `ExportKey`, etc.).
//!
//! 2. **Control Plane Router (`control_router`)** — internal-only (SG-self or Unix socket):
//!    - `GET /control/status`
//!    - `POST /control/message`
//!
//!    Requires mandatory constant-time bearer auth on TCP.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use anyhow::{Result, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use qos_core::protocol::ProtocolPhase;
use qos_core::protocol::msg::ProtocolMsg;
use qos_core::protocol::services::boot::manifest::VersionedManifestEnvelope;
use qos_nsm::types::NsmResponse;
use serde::{Deserialize, Serialize};
use spr_tvc_wire::constants::QOS_P256_PUBLIC_LEN;
use subtle::ConstantTimeEq;

use crate::attestation::{
    WireBootProof, is_lower_hex, validate_production_manifest, verify_live_boot_proof,
};
use crate::transport::{MAX_CONTROL_REQUEST_BYTES, QosControlTransport};

const EPHEMERAL_KEY_HEX_LEN: usize = QOS_P256_PUBLIC_LEN * 2;
const MAX_BOOT_PROOF_CACHE: usize = 32;

/// Status returned by `GET /control/status` for peer discovery and monitoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlStatus {
    pub phase: String,
    pub provisioned: bool,
    pub boot_proof_cached: bool,
    pub active_ephemeral_key_hex: Option<String>,
    pub manifest_nonce: Option<u32>,
}

pub struct HostState {
    transport: Arc<dyn QosControlTransport>,
    root_ca_der: Vec<u8>,
    boot_proof_auth: Option<String>,
    control_auth: Option<String>,
    manifest: RwLock<Option<VersionedManifestEnvelope>>,
    active_key_hex: RwLock<Option<String>>,
    boot_proofs: RwLock<HashMap<String, WireBootProof>>,
}

impl HostState {
    pub fn new(
        transport: Arc<dyn QosControlTransport>,
        root_ca_der: Vec<u8>,
        boot_proof_auth: Option<String>,
        control_auth: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            transport,
            root_ca_der,
            boot_proof_auth,
            control_auth,
            manifest: RwLock::new(None),
            active_key_hex: RwLock::new(None),
            boot_proofs: RwLock::new(HashMap::new()),
        })
    }

    /// True once this host holds a verified live `WireBootProof` for the running enclave.
    pub fn is_ready(&self) -> bool {
        self.active_key_hex
            .read()
            .expect("active_key_hex lock")
            .is_some()
    }

    pub fn active_ephemeral_key_hex(&self) -> Option<String> {
        self.active_key_hex
            .read()
            .expect("active_key_hex lock")
            .clone()
    }

    pub fn set_manifest(&self, envelope: VersionedManifestEnvelope) {
        *self.manifest.write().expect("manifest lock") = Some(envelope);
    }

    /// Send a QOS `ProtocolMsg` to the enclave control socket, validating and
    /// capturing the manifest on `BootStandardRequest` / `BootKeyForwardRequest`.
    pub async fn send_control(&self, msg: ProtocolMsg) -> Result<ProtocolMsg> {
        let pending_manifest = match &msg {
            ProtocolMsg::BootStandardRequest {
                manifest_envelope, ..
            }
            | ProtocolMsg::BootKeyForwardRequest {
                manifest_envelope, ..
            } => {
                validate_production_manifest(manifest_envelope)?;
                Some((**manifest_envelope).clone())
            }
            _ => None,
        };

        let resp = self.transport.send(msg).await?;
        if let Some(env) = pending_manifest
            && matches!(
                resp,
                ProtocolMsg::BootStandardResponse { .. }
                    | ProtocolMsg::BootKeyForwardResponse { .. }
            )
        {
            self.set_manifest(env);
        }
        Ok(resp)
    }

    /// Query `LiveAttestationDocRequest`, verify against the pinned Nitro root CA
    /// (`AWS Nitro Root G1` in production) and the enclave's `ManifestEnvelopeV2`,
    /// cache, and return the verified 3-field `WireBootProof`.
    ///
    /// Stateless across `spr-qos-hostd` restarts because QOS returns the active
    /// `manifest_envelope` directly inside `LiveAttestationDocResponse`.
    pub async fn fetch_and_cache_live_boot_proof(&self) -> Result<WireBootProof> {
        let resp = self
            .transport
            .send(ProtocolMsg::LiveAttestationDocRequest)
            .await?;
        let (doc_der, envelope) = match resp {
            ProtocolMsg::LiveAttestationDocResponse {
                nsm_response: NsmResponse::Attestation { document },
                manifest_envelope: Some(envelope),
            } => (document, *envelope),
            other => bail!("unexpected LiveAttestationDocResponse: {other:?}"),
        };
        let proof = verify_live_boot_proof(&doc_der, &envelope, &self.root_ca_der)?;
        self.set_manifest(envelope);
        {
            let mut cache = self.boot_proofs.write().expect("boot_proofs lock");
            if cache.len() >= MAX_BOOT_PROOF_CACHE {
                cache.clear();
            }
            cache.insert(proof.ephemeral_public_key_hex.clone(), proof.clone());
        }
        *self.active_key_hex.write().expect("active_key_hex lock") =
            Some(proof.ephemeral_public_key_hex.clone());
        Ok(proof)
    }

    pub fn cached_boot_proof(&self, key_hex: &str) -> Option<WireBootProof> {
        self.boot_proofs
            .read()
            .expect("boot_proofs lock")
            .get(key_hex)
            .cloned()
    }

    pub fn current_boot_proof(&self) -> Option<WireBootProof> {
        let key = self.active_ephemeral_key_hex()?;
        self.cached_boot_proof(&key)
    }

    pub async fn status(&self) -> Result<ControlStatus> {
        let resp = self.transport.send(ProtocolMsg::StatusRequest).await?;
        let phase = match resp {
            ProtocolMsg::StatusResponse(phase) => phase,
            other => bail!("unexpected StatusResponse: {other:?}"),
        };
        let provisioned = matches!(phase, ProtocolPhase::QuorumKeyProvisioned);
        let manifest_nonce = self
            .manifest
            .read()
            .expect("manifest lock")
            .as_ref()
            .map(|env| env.clone().manifest().namespace().nonce);
        let active_key = self.active_ephemeral_key_hex();
        Ok(ControlStatus {
            phase: format!("{phase:?}"),
            provisioned,
            boot_proof_cached: active_key.is_some(),
            active_ephemeral_key_hex: active_key,
            manifest_nonce,
        })
    }
}

/// Read-only Boot Proof router exposed ONLY to `tvc-gateway`.
pub fn boot_proof_router(state: Arc<HostState>) -> Router {
    Router::new()
        .route("/health", get(boot_proof_health))
        .route("/internal/boot-proof", get(get_current_boot_proof))
        .route("/internal/boot-proof/{key}", get(get_boot_proof_by_key))
        .with_state(state)
}

/// Authenticated control-plane router exposed ONLY to internal peer hosts / operators.
pub fn control_router(state: Arc<HostState>) -> Router {
    Router::new()
        .route("/control/status", get(get_control_status))
        .route("/control/message", post(post_control_message))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_REQUEST_BYTES))
        .with_state(state)
}

fn check_auth(expected: Option<&str>, headers: &HeaderMap) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(provided) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    provided.as_bytes().ct_eq(expected.as_bytes()).into()
}

async fn boot_proof_health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn get_current_boot_proof(
    State(state): State<Arc<HostState>>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(state.boot_proof_auth.as_deref(), &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if let Some(cached) = state.current_boot_proof() {
        return Json(cached).into_response();
    }
    match state.fetch_and_cache_live_boot_proof().await {
        Ok(proof) => Json(proof).into_response(),
        Err(error) => {
            tracing::warn!(%error, "live boot proof unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, "boot proof unavailable").into_response()
        }
    }
}

async fn get_boot_proof_by_key(
    State(state): State<Arc<HostState>>,
    Path(key_hex): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !check_auth(state.boot_proof_auth.as_deref(), &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if !is_lower_hex(&key_hex, EPHEMERAL_KEY_HEX_LEN) {
        return (StatusCode::BAD_REQUEST, "invalid ephemeral key hex").into_response();
    }
    if let Some(cached) = state.cached_boot_proof(&key_hex) {
        return Json(cached).into_response();
    }
    if let Ok(proof) = state.fetch_and_cache_live_boot_proof().await
        && proof.ephemeral_public_key_hex == key_hex
    {
        return Json(proof).into_response();
    }
    (StatusCode::NOT_FOUND, "boot proof not found for key").into_response()
}

async fn get_control_status(State(state): State<Arc<HostState>>, headers: HeaderMap) -> Response {
    if !check_auth(state.control_auth.as_deref(), &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    match state.status().await {
        Ok(status) => Json(status).into_response(),
        Err(error) => {
            tracing::warn!(%error, "control status query failed");
            (StatusCode::BAD_GATEWAY, "enclave control unreachable").into_response()
        }
    }
}

async fn post_control_message(
    State(state): State<Arc<HostState>>,
    headers: HeaderMap,
    Json(msg): Json<ProtocolMsg>,
) -> Response {
    if !check_auth(state.control_auth.as_deref(), &headers) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    match state.send_control(msg).await {
        Ok(resp) => Json(resp).into_response(),
        Err(error) => {
            tracing::warn!(%error, "control message failed");
            (StatusCode::BAD_GATEWAY, error.to_string()).into_response()
        }
    }
}
