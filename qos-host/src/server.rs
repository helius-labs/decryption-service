//! Separated HTTP servers for `spr-qos-hostd`:
//! - `boot_proof_router` (:3001): read-only, gateway-facing (`/health`, `/internal/boot-proof[/{key}]`).
//! - `control_router` (:3002): internal-only (`/control/status`, `/control/message`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, RwLock};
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
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::attestation::{
    FleetIdentity, WireBootProof, is_lower_hex, validate_production_manifest,
    verify_live_boot_proof, verify_wire_boot_proof,
};
use crate::transport::{ControlClient, MAX_CONTROL_REQUEST_BYTES};

const EPHEMERAL_KEY_HEX_LEN: usize = QOS_P256_PUBLIC_LEN * 2;
const MAX_BOOT_PROOF_CACHE: usize = 256;
const MAX_INFLIGHT_PEER_LOOKUPS: usize = 32;
const NO_FORWARD_HEADER: &str = "x-qos-no-forward";

type InflightLookupRx = watch::Receiver<Option<Option<WireBootProof>>>;
type InflightLookupMap = Arc<StdMutex<HashMap<String, InflightLookupRx>>>;

struct InflightLookupGuard {
    map: InflightLookupMap,
    key: String,
    rx: InflightLookupRx,
}

impl Drop for InflightLookupGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock()
            && guard
                .get(&self.key)
                .is_some_and(|existing| existing.same_channel(&self.rx))
        {
            guard.remove(&self.key);
        }
    }
}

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
    local_identity: Option<FleetIdentity>,
    proofs: HashMap<String, WireBootProof>,
}

impl BootProofStore {
    fn insert_active(&mut self, proof: WireBootProof, identity: FleetIdentity) {
        self.active_key = Some(proof.ephemeral_public_key_hex.clone());
        self.local_identity = Some(identity);
        self.insert_entry(proof);
    }

    fn insert_peer(&mut self, proof: WireBootProof) {
        self.insert_entry(proof);
    }

    fn insert_entry(&mut self, proof: WireBootProof) {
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
    live_fetch_lock: AsyncMutex<()>,
    inflight_peer_lookups: InflightLookupMap,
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
            live_fetch_lock: AsyncMutex::new(()),
            inflight_peer_lookups: Arc::new(StdMutex::new(HashMap::new())),
        })
    }

    pub fn is_ready(&self) -> bool {
        self.store.read().expect("store lock").active_key.is_some()
    }

    fn clear_readiness(&self) {
        let mut store = self.store.write().expect("store lock");
        store.active_key = None;
        store.local_identity = None;
    }

    /// Synchronizes readiness with the enclave: auto-hydrates the verified live
    /// Boot Proof once `QuorumKeyProvisioned`, or clears readiness on reset or
    /// unreachable enclave control socket.
    pub async fn sync_readiness(&self) -> Result<bool> {
        let resp = match self.control.send(ProtocolMsg::StatusRequest).await {
            Ok(resp) => resp,
            Err(err) => {
                self.clear_readiness();
                return Err(err);
            }
        };
        let ProtocolMsg::StatusResponse(phase) = resp else {
            self.clear_readiness();
            bail!("unexpected StatusResponse");
        };
        if matches!(phase, ProtocolPhase::QuorumKeyProvisioned) {
            if !self.is_ready() {
                self.ensure_live_boot_proof().await?;
            }
            Ok(true)
        } else {
            self.clear_readiness();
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
            self.clear_readiness();
        }
        self.control.send(msg).await
    }

    /// Single-flight wrapper around `fetch_and_cache_live_boot_proof` so concurrent
    /// cold-start requests do not stampede the enclave's NSM attestation socket.
    pub async fn ensure_live_boot_proof(&self) -> Result<WireBootProof> {
        if let Some(cached) = self.current_boot_proof() {
            return Ok(cached);
        }
        let _guard = self.live_fetch_lock.lock().await;
        if let Some(cached) = self.current_boot_proof() {
            return Ok(cached);
        }
        self.fetch_and_cache_live_boot_proof_locked().await
    }

    /// Fetches, verifies against `root_ca_der`, and caches this enclave's live Boot Proof.
    pub async fn fetch_and_cache_live_boot_proof(&self) -> Result<WireBootProof> {
        let _guard = self.live_fetch_lock.lock().await;
        self.fetch_and_cache_live_boot_proof_locked().await
    }

    async fn fetch_and_cache_live_boot_proof_locked(&self) -> Result<WireBootProof> {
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
        let identity = FleetIdentity::from_envelope(&envelope)?;
        self.store
            .write()
            .expect("store lock")
            .insert_active(proof.clone(), identity);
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

    fn local_identity(&self) -> Option<FleetIdentity> {
        self.store
            .read()
            .expect("store lock")
            .local_identity
            .clone()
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

    /// Single-hop, single-flight, identity-pinned peer lookup on local miss for
    /// multi-node ALB deployments.
    async fn lookup_peer_boot_proof(&self, key_hex: &str) -> Option<WireBootProof> {
        let expected_identity = self.local_identity()?;
        let peers = self.peer_urls();
        if peers.is_empty() {
            return None;
        }

        enum LookupAction {
            Wait(InflightLookupRx),
            Run(
                watch::Sender<Option<Option<WireBootProof>>>,
                InflightLookupGuard,
            ),
            Saturated,
        }

        let (tx, _guard) = loop {
            if let Some(cached) = self.cached_boot_proof(key_hex) {
                return Some(cached);
            }
            let action = {
                let mut inflight = self.inflight_peer_lookups.lock().expect("inflight lock");
                if let Some(existing_rx) = inflight.get(key_hex).cloned() {
                    LookupAction::Wait(existing_rx)
                } else if inflight.len() >= MAX_INFLIGHT_PEER_LOOKUPS {
                    LookupAction::Saturated
                } else {
                    let (tx, rx) = watch::channel(None);
                    inflight.insert(key_hex.to_owned(), rx.clone());
                    LookupAction::Run(
                        tx,
                        InflightLookupGuard {
                            map: Arc::clone(&self.inflight_peer_lookups),
                            key: key_hex.to_owned(),
                            rx,
                        },
                    )
                }
            };

            match action {
                LookupAction::Wait(mut rx) => {
                    // If the leading caller was cancelled before publishing a result,
                    // `wait_for` returns Err(RecvError); loop so this caller retries.
                    if let Ok(answer) = rx.wait_for(|v| v.is_some()).await {
                        return answer.clone().flatten();
                    }
                    continue;
                }
                LookupAction::Saturated => return None,
                LookupAction::Run(tx, guard) => break (tx, guard),
            }
        };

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
            let identity = expected_identity.clone();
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
                verify_wire_boot_proof(&proof, &key, &root_ca, Some(&identity)).ok()
            });
        }
        let mut found = None;
        while let Some(res) = set.join_next().await {
            if let Ok(Some(verified)) = res {
                set.abort_all();
                self.store
                    .write()
                    .expect("store lock")
                    .insert_peer(verified.clone());
                found = Some(verified);
                break;
            }
        }
        let _ = tx.send(Some(found.clone()));
        found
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
    let authed = Router::new()
        .route("/internal/boot-proof", get(get_current_boot_proof))
        .route("/internal/boot-proof/{key}", get(get_boot_proof_by_key))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_boot_proof_auth,
        ));
    Router::new()
        .route("/health", get(boot_proof_health))
        .merge(authed)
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

async fn require_boot_proof_auth(
    State(state): State<Arc<HostState>>,
    request: Request,
    next: Next,
) -> Response {
    if !check_auth(state.boot_proof_auth.as_deref(), request.headers()) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    next.run(request).await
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

async fn get_current_boot_proof(State(state): State<Arc<HostState>>) -> Response {
    match state.ensure_live_boot_proof().await {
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
    if !is_lower_hex(&key_hex, EPHEMERAL_KEY_HEX_LEN) {
        return (StatusCode::BAD_REQUEST, "invalid ephemeral key hex").into_response();
    }
    if let Some(cached) = state.cached_boot_proof(&key_hex) {
        return Json(cached).into_response();
    }
    if !state.is_ready()
        && let Ok(proof) = state.ensure_live_boot_proof().await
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
            (StatusCode::BAD_GATEWAY, "enclave control request failed").into_response()
        }
    }
}
