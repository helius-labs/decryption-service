use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use cadence_macros::statsd_time;
use serde::Deserialize;
use tower_http::set_header::SetResponseHeaderLayer;
use utoipa::ToSchema;

use crate::api_keys::ApiKeys;
use crate::config::Config;
use crate::error::ApiError;
use crate::error::Problem;
use crate::json::RawEncryptedRequest;
use crate::limits::InFlightLimiter;
use crate::project::Caller;
use crate::turnkey::Turnkey;
use crate::upstream::{Enclave, Forwarded};

pub const DECRYPTION_SERVICE_PREFIX: &str = "/v1/decryption";
const JSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/json");

pub struct AppState {
    pub origin_auth_header: String,
    pub api_keys: ApiKeys,
    pub enclave: Enclave,
    pub turnkey: Turnkey,
    pub limiter: InFlightLimiter,
}

impl AppState {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        Ok(Self {
            origin_auth_header: config.origin_auth_header.clone(),
            api_keys: ApiKeys::new(&config.dev_api)?,
            enclave: Enclave::new(config.enclave.clone())?,
            turnkey: Turnkey::new(&config.turnkey)?,
            limiter: InFlightLimiter::new(
                config.enclave.max_in_flight_per_project,
                "enclave.in_flight_rejected",
            ),
        })
    }
}

pub fn router(state: Arc<AppState>, max_body_bytes: usize) -> Router {
    let decryption_service = Router::new().route("/operations", post(decryption_operations));
    Router::new()
        .route("/health", get(health))
        .nest(DECRYPTION_SERVICE_PREFIX, decryption_service)
        .fallback(not_found)
        .layer(middleware::from_fn(track))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

/// The enclave's encrypted response and the Boot Proof of the replica that
/// answered.
#[derive(ToSchema)]
#[schema(rename_all = "camelCase")]
#[allow(dead_code)]
pub(crate) struct Operated {
    /// The enclave's `EncryptedResponse`.
    #[schema(value_type = Object)]
    response: (),
    /// Turnkey's Boot Proof for the replica that signed `response`.
    #[schema(value_type = Object)]
    boot_proof: (),
}

/// The app proof an enclave answer carries, as far as locating its Boot Proof.
#[derive(Deserialize)]
struct AppProofCarrier {
    tvc_app_proof: AppProofKey,
}

#[derive(Deserialize)]
struct AppProofKey {
    public_key: String,
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

/// The enclave's `EncryptedRequest` (OpenAPI shape).
#[derive(ToSchema)]
#[allow(dead_code)]
struct DecryptionEncryptedRequest {
    version: u8,
    quorum_key_id: String,
    /// Decimal string of the quorum key epoch.
    quorum_key_epoch: String,
    /// Hex ciphertext.
    ciphertext: String,
}

/// Run a decryption-service operation
///
/// Forwards the client's encrypted request as it is and returns the Boot
/// Proof of the replica that answered.
#[utoipa::path(
    post,
    path = "/v1/decryption/operations",
    tag = "Decryption service",
    request_body = DecryptionEncryptedRequest,
    responses(
        (
            status = 200,
            description = "The enclave's answer and its evidence",
            body = Operated,
        ),
        (status = "4XX", description = "Refused, or the enclave or Turnkey did not answer", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub(crate) async fn decryption_operations(
    State(state): State<Arc<AppState>>,
    Caller(project): Caller,
    RawEncryptedRequest(request_body): RawEncryptedRequest,
) -> Result<Response, ApiError> {
    let permit = state.limiter.try_acquire(&project)?;
    // Complete the upstream call in a spawned task holding the in-flight
    // permit so client cancellation cannot free concurrency slots while the
    // enclave is still working on the request.
    let task_state = Arc::clone(&state);
    let outcome = match tokio::spawn(async move {
        let _permit = permit;
        task_state.enclave.operations(request_body).await
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => Err(ApiError::EnclaveUnavailable),
    };
    Ok(answer(&state, outcome).await)
}

/// The client's answer to an enclave outcome: a success with the Boot Proof
/// of the replica that answered, the enclave's refusal as it is, or the
/// failure.
async fn answer(state: &AppState, outcome: Result<Forwarded, ApiError>) -> Response {
    let answered = async {
        let forwarded = outcome?;
        if !forwarded.is_success() {
            return Ok(forwarded.into_response());
        }
        let boot_proof = state
            .turnkey
            .boot_proof(&app_proof_key(&forwarded.body)?)
            .await?;
        Ok(compose_operated(&forwarded.body, &boot_proof))
    }
    .await;
    answered.unwrap_or_else(|error: ApiError| error.into_response())
}

/// Splices two already-validated JSON objects into `{"response":...,"bootProof":...}`
/// without re-parsing either payload.
fn compose_operated(response: &[u8], boot_proof: &[u8]) -> Response {
    const PREFIX: &[u8] = br#"{"response":"#;
    const MIDDLE: &[u8] = br#","bootProof":"#;
    let mut body =
        Vec::with_capacity(PREFIX.len() + response.len() + MIDDLE.len() + boot_proof.len() + 1);
    body.extend_from_slice(PREFIX);
    body.extend_from_slice(response);
    body.extend_from_slice(MIDDLE);
    body.extend_from_slice(boot_proof);
    body.push(b'}');
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, JSON_CONTENT_TYPE)],
        body,
    )
        .into_response()
}

async fn track(request: Request, next: Next) -> Response {
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", |path| route_name(path.as_str()));
    let started = Instant::now();
    let response = next.run(request).await;
    let status = response.status();
    statsd_time!("request.latency", started.elapsed(), "route" => route, "status" => status.as_str());
    response
}

fn route_name(matched: &str) -> &'static str {
    match matched.strip_prefix(DECRYPTION_SERVICE_PREFIX) {
        Some("/operations") => "decryption_operations",
        Some(_) | None => "other",
    }
}

/// The Boot Proof lookup key of the replica that signed an enclave answer.
fn app_proof_key(body: &[u8]) -> Result<String, ApiError> {
    serde_json::from_slice::<AppProofCarrier>(body)
        .map(|carrier| carrier.tvc_app_proof.public_key)
        .map_err(|_| ApiError::InvalidEnclaveAnswer)
}

#[cfg(test)]
#[path = "../tests/unit/routing_and_authorization.rs"]
mod tests;
