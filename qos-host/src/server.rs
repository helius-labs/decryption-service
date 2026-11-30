//! Separated HTTP servers for `spr-qos-hostd`:
//! - `boot_proof_router` (:3001): read-only, gateway-facing (`/health`, `/internal/boot-proof[/{key}]`).
//! - `control_router` (:3002): internal-only (`/control/status`, `/control/message`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Result, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use qos_core::protocol::ProtocolPhase;
use qos_core::protocol::msg::ProtocolMsg;
use qos_nsm::types::NsmResponse;
use serde::{Deserialize, Serialize};
use spr_tvc_wire::constants::QOS_P256_PUBLIC_LEN;
use subtle::ConstantTimeEq;

use crate::attestation::{
    WireBootProof, is_lower_hex, validate_production_manifest, verify_live_boot_proof,
    verify_wire_boot_proof,
};
use crate::transport::{ControlClient, MAX_CONTROL_REQUEST_BYTES};

const EPHEMERAL_KEY_HEX_LEN: usize = QOS_P256_PUBLIC_LEN * 2;
const MAX_BOOT_PROOF_CACHE: usize = 256;
const NO_FORWARD_HEADER: &str = "x-qos-no-forward";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlStatus {
    pub phase: String,
    pub provisioned: bool,
    pub boot_proof_cached: bool,
    pub active_ephemeral_key_hex: Option<String>,
}

#[derive(Default)]
struct BootProofStore {
    active_key: Option<String>,
    proofs: HashMap<String, WireBootProof>,
}

impl BootProofStore {
    fn insert(&mut self, proof: WireBootProof, make_active: bool) {
        if make_active {
            self.active_key = Some(proof.ephemeral_public_key_hex.clone());
        }
        if self.proofs.len() >= MAX_BOOT_PROOF_CACHE
            && !self.proofs.contains_key(&proof.ephemeral_public_key_hex)
        {
            let active = self.active_key.clone();
            self.proofs
                .retain(|k, _| active.as_deref().is_some_and(|a| k == a));
        }
        self.proofs
            .insert(proof.ephemeral_public_key_hex.clone(), proof);
    }
}

pub struct HostState {
    control: ControlClient,
    root_ca_der: Vec<u8>,
    boot_proof_auth: Option<String>,
    control_auth: Option<String>,
    peer_boot_proof_urls: Vec<String>,
    peer_boot_proof_file: Option<PathBuf>,
    peer_http: reqwest::Client,
    store: RwLock<BootProofStore>,
}

impl HostState {
    pub fn with_peers(
        control: ControlClient,
        root_ca_der: Vec<u8>,
        boot_proof_auth: Option<String>,
        control_auth: Option<String>,
        peer_boot_proof_urls: Vec<String>,
        peer_boot_proof_file: Option<PathBuf>,
    ) -> Arc<Self> {
        let peer_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3))
            .build()
            .expect("build peer boot-proof HTTP client");
        Arc::new(Self {
            control,
            root_ca_der,
            boot_proof_auth,
            control_auth,
            peer_boot_proof_urls,
            peer_boot_proof_file,
            peer_http,
            store: RwLock::new(BootProofStore::default()),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.store.read().expect("store lock").active_key.is_some()
    }

    /// Synchronizes readiness with the enclave: auto-hydrates the verified live
    /// Boot Proof once `QuorumKeyProvisioned`, or clears readiness on reset.
    pub async fn sync_readiness(&self) -> Result<bool> {
        let ProtocolMsg::StatusResponse(phase) =
            self.control.send(ProtocolMsg::StatusRequest).await?
        else {
            bail!("unexpected StatusResponse");
        };
        if matches!(phase, ProtocolPhase::QuorumKeyProvisioned) {
            if !self.is_ready() {
                self.fetch_and_cache_live_boot_proof().await?;
            }
            Ok(true)
        } else {
            self.store.write().expect("store lock").active_key = None;
            Ok(false)
        }
    }

    /// Sends a control message to the enclave, validating any production manifest first.
    pub async fn send_control(&self, msg: ProtocolMsg) -> Result<ProtocolMsg> {
        if let ProtocolMsg::BootStandardRequest {
            manifest_envelope, ..
        }
        | ProtocolMsg::BootKeyForwardRequest {
            manifest_envelope, ..
        } = &msg
        {
            validate_production_manifest(manifest_envelope)?;
        }
        self.control.send(msg).await
    }

    /// Fetches, verifies against `root_ca_der`, and caches this enclave's live Boot Proof.
    pub async fn fetch_and_cache_live_boot_proof(&self) -> Result<WireBootProof> {
        let resp = self
            .control
            .send(ProtocolMsg::LiveAttestationDocRequest)
            .await?;
        let ProtocolMsg::LiveAttestationDocResponse {
            nsm_response: NsmResponse::Attestation { document },
            manifest_envelope: Some(envelope),
        } = resp
        else {
            bail!("unexpected LiveAttestationDocResponse: {resp:?}");
        };
        let proof = verify_live_boot_proof(&document, &envelope, &self.root_ca_der)?;
        self.store
            .write()
            .expect("store lock")
            .insert(proof.clone(), true);
        Ok(proof)
    }

    fn current_boot_proof(&self) -> Option<WireBootProof> {
        let store = self.store.read().expect("store lock");
        store
            .active_key
            .as_deref()
            .and_then(|k| store.proofs.get(k))
            .cloned()
    }

    fn cached_boot_proof(&self, key_hex: &str) -> Option<WireBootProof> {
        self.store
            .read()
            .expect("store lock")
            .proofs
            .get(key_hex)
            .cloned()
    }

    fn peer_urls(&self) -> Vec<String> {
        let mut peers = self.peer_boot_proof_urls.clone();
        if let Some(path) = &self.peer_boot_proof_file
            && let Ok(raw) = std::fs::read_to_string(path)
        {
            peers.extend(
                raw.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_owned),
            );
        }
        peers
    }

    /// Single-hop verified peer lookup on local miss for multi-node ALB deployments.
    async fn lookup_peer_boot_proof(&self, key_hex: &str) -> Option<WireBootProof> {
        let peers = self.peer_urls();
        if peers.is_empty() {
            return None;
        }
        let mut set = tokio::task::JoinSet::new();
        for peer in peers {
            let url = format!(
                "{}/internal/boot-proof/{key_hex}",
                peer.trim_end_matches('/')
            );
            let http = self.peer_http.clone();
            let auth = self.boot_proof_auth.clone();
            let root_ca = self.root_ca_der.clone();
            let key = key_hex.to_owned();
            set.spawn(async move {
                let mut req = http.get(url).header(NO_FORWARD_HEADER, "1");
                if let Some(auth) = auth {
                    req = req.header(header::AUTHORIZATION, auth);
                }
                let resp = req.send().await.ok()?;
                if resp.status() != StatusCode::OK {
                    return None;
                }
                let proof: WireBootProof = resp.json().await.ok()?;
                verify_wire_boot_proof(&proof, &key, &root_ca).ok()
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(verified)) = res {
                set.abort_all();
                self.store
                    .write()
                    .expect("store lock")
                    .insert(verified.clone(), false);
                return Some(verified);
            }
        }
        None
    }

    pub async fn status(&self) -> Result<ControlStatus> {
        let ProtocolMsg::StatusResponse(phase) =
            self.control.send(ProtocolMsg::StatusRequest).await?
        else {
            bail!("unexpected StatusResponse");
        };
        let active_key = self.store.read().expect("store lock").active_key.clone();
        Ok(ControlStatus {
            phase: format!("{phase:?}"),
            provisioned: matches!(phase, ProtocolPhase::QuorumKeyProvisioned),
            boot_proof_cached: active_key.is_some(),
            active_ephemeral_key_hex: active_key,
        })
    }
}

pub fn boot_proof_router(state: Arc<HostState>) -> Router {
    Router::new()
        .route("/health", get(boot_proof_health))
        .route("/internal/boot-proof", get(get_current_boot_proof))
        .route("/internal/boot-proof/{key}", get(get_boot_proof_by_key))
        .with_state(state)
}

pub fn control_router(state: Arc<HostState>) -> Router {
    Router::new()
        .route("/control/status", get(get_control_status))
        .route("/control/message", post(post_control_message))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_REQUEST_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_control_auth,
        ))
        .with_state(state)
}

async fn require_control_auth(
    State(state): State<Arc<HostState>>,
    request: Request,
    next: Next,
) -> Response {
    if !check_auth(state.control_auth.as_deref(), request.headers()) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    next.run(request).await
}

fn check_auth(expected: Option<&str>, headers: &HeaderMap) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|provided| provided.as_bytes().ct_eq(expected.as_bytes()).into())
}

async fn boot_proof_health(State(state): State<Arc<HostState>>) -> Response {
    if state.is_ready() {
        (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            r#"{"status":"not_provisioned"}"#,
        )
            .into_response()
    }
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
    if !headers.contains_key(NO_FORWARD_HEADER)
        && let Some(peer_proof) = state.lookup_peer_boot_proof(&key_hex).await
    {
        return Json(peer_proof).into_response();
    }
    (StatusCode::NOT_FOUND, "boot proof not found for key").into_response()
}

async fn get_control_status(State(state): State<Arc<HostState>>) -> Response {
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
    Json(msg): Json<ProtocolMsg>,
) -> Response {
    match state.send_control(msg).await {
        Ok(resp) => Json(resp).into_response(),
        Err(error) => {
            tracing::warn!(%error, "control message failed");
            (StatusCode::BAD_GATEWAY, error.to_string()).into_response()
        }
    }
}
