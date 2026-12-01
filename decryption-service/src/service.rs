//! QOS startup, discovery, and HTTP routing.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Request, Response};
use axum::response::IntoResponse;
use axum::Router;
use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, ManifestEnvelopeV2, VersionedManifestEnvelope,
};
use qos_core::protocol::services::boot::PivotConfigV2;
use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_p256::P256Pair;
use spr_tvc_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_REQUEST_BYTES, TVC_APP_PROOF_SCHEME, TVC_QOS_PING_PROOF_TYPE,
};
use spr_tvc_wire::encoding::{is_rfc8785, jcs_serialize};
use spr_tvc_wire::types::{
    parse_qos_ping_challenge, parse_qos_ping_request, AppProof, HealthResponse, HealthStatus,
    QosPingResponse, ServiceInfo,
};

use crate::http::{self, PublicError};
use crate::keys::{self, MASTER_SEED_LEN};
use crate::request::sign_ephemeral_low_s;
use crate::{operations, Release};
use zeroize::Zeroizing;

/// A running release: what it advertises and the QOS keys it answers with.
pub struct Service {
    pub(crate) info: ServiceInfo,
    pub(crate) health_json: Option<axum::body::Bytes>,
    pub(crate) info_json: Option<axum::body::Bytes>,
    pub(crate) ephemeral: P256Pair,
    pub(crate) quorum: P256Pair,
    pub(crate) master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
}

impl Service {
    pub(crate) fn new(info: ServiceInfo, ephemeral: P256Pair, quorum: P256Pair) -> Self {
        let master_seed = keys::master_seed(&quorum);
        let health_json = jcs_serialize(&HealthResponse {
            status: HealthStatus::Healthy,
        })
        .ok()
        .map(axum::body::Bytes::from);
        let info_json = jcs_serialize(&info).ok().map(axum::body::Bytes::from);
        Self {
            info,
            health_json,
            info_json,
            ephemeral,
            quorum,
            master_seed,
        }
    }

    /// Loads the QOS keys from the canonical paths and binds discovery to the approved manifest.
    ///
    /// `argv` is `std::env::args().skip(1)`. It must equal the manifest's pivot arguments.
    pub fn load(release: Release) -> io::Result<Self> {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        Self::load_from(
            release,
            Path::new(EPHEMERAL_KEY_FILE),
            Path::new(QUORUM_FILE),
            Path::new(MANIFEST_FILE),
            &argv,
        )
    }

    pub(crate) fn load_from(
        release: Release,
        ephemeral_path: &Path,
        quorum_path: &Path,
        manifest_path: &Path,
        argv: &[String],
    ) -> io::Result<Self> {
        let ephemeral = P256Pair::from_hex_file(ephemeral_path)
            .map_err(|_| io::Error::other("failed to load QOS ephemeral key"))?;
        let quorum = P256Pair::from_hex_file(quorum_path)
            .map_err(|_| io::Error::other("failed to load QOS quorum key"))?;
        let versioned = VersionedManifestEnvelope::try_from_slice_compat(&fs::read(manifest_path)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        versioned
            .check_approvals()
            .map_err(|_| io::Error::other("QOS manifest approvals do not meet the threshold"))?;
        let VersionedManifestEnvelope::V2(ManifestEnvelopeV2 { manifest, .. }) = versioned else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QOS manifest envelope must be schema v2",
            ));
        };
        if manifest.namespace.quorum_key != quorum.public_key().to_bytes() {
            return Err(io::Error::other(
                "QOS quorum key does not match the approved manifest",
            ));
        }
        require_hosted_pivot(&manifest.pivot, argv)?;
        let info =
            release.service_info(canonical_json_hash(&manifest), manifest.pivot.hash, &quorum);
        Ok(Self::new(info, ephemeral, quorum))
    }
}

/// The process may boot only with the launch configuration the manifest approved.
pub(crate) fn require_hosted_pivot(pivot: &PivotConfigV2, argv: &[String]) -> io::Result<()> {
    if pivot.debug_mode || !pivot.env.is_empty() || pivot.args.as_slice() != argv {
        return Err(io::Error::other(
            "QOS launch arguments do not match the approved manifest",
        ));
    }
    Ok(())
}

pub(crate) fn router(service: Arc<Service>) -> Router {
    Router::new().fallback(dispatch).with_state(service)
}

const MAX_PING_BODY_BYTES: usize = 4_096;

async fn serve_get_json(
    body: Body,
    serialized: Option<&axum::body::Bytes>,
    serialize_error: PublicError,
) -> Response<Body> {
    if to_bytes(body, 0).await.is_err() {
        return PublicError::RequestTooLarge.into_response();
    }
    match serialized {
        Some(json) => http::ok(json.clone()),
        None => serialize_error.into_response(),
    }
}

async fn dispatch(State(service): State<Arc<Service>>, request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();
    match (parts.method.as_str(), parts.uri.path()) {
        ("GET", "/health") => {
            serve_get_json(body, service.health_json.as_ref(), PublicError::Unavailable).await
        }
        ("GET", "/v1/info") => {
            serve_get_json(
                body,
                service.info_json.as_ref(),
                PublicError::InvalidRequest,
            )
            .await
        }
        ("POST", "/v1/ping" | "/v1/operations") if !has_json_content_type(&parts.headers) => {
            PublicError::InvalidRequest.into_response()
        }
        ("POST", path @ ("/v1/ping" | "/v1/operations")) => {
            let is_ping = path == "/v1/ping";
            let Ok(max_ops) = usize::try_from(
                service
                    .info
                    .max_encrypted_request_bytes
                    .min(MAX_ENCRYPTED_REQUEST_BYTES),
            ) else {
                return PublicError::Unavailable.into_response();
            };
            let body_limit = if is_ping {
                max_ops.min(MAX_PING_BODY_BYTES)
            } else {
                max_ops
            };
            let Ok(body) = to_bytes(body, body_limit).await else {
                return PublicError::RequestTooLarge.into_response();
            };
            tokio::task::spawn_blocking(move || {
                if is_ping {
                    handle_ping(&service, &body)
                } else {
                    operations::handle(&service, &body)
                }
            })
            .await
            .unwrap_or_else(|_| PublicError::Unavailable.into_response())
        }
        (_, "/v1/ping" | "/v1/operations" | "/health" | "/v1/info") => {
            PublicError::MethodNotAllowed.into_response()
        }
        _ => PublicError::NotFound.into_response(),
    }
}

fn has_json_content_type(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim() == "application/json")
}

fn handle_ping(service: &Service, body: &[u8]) -> Response<Body> {
    let invalid = || PublicError::InvalidRequest.into_response();
    let Ok(body) = std::str::from_utf8(body) else {
        return invalid();
    };
    let Ok(request) = parse_qos_ping_request(body) else {
        return invalid();
    };
    if request.version != API_VERSION {
        return invalid();
    }
    let Ok(plaintext) = service.quorum.decrypt(&request.encrypted_challenge) else {
        return invalid();
    };
    let Ok(proof_payload) = std::str::from_utf8(&plaintext) else {
        return invalid();
    };
    let Ok(challenge) = parse_qos_ping_challenge(proof_payload) else {
        return invalid();
    };
    if challenge.version != API_VERSION
        || challenge.r#type != TVC_QOS_PING_PROOF_TYPE
        || !is_rfc8785(proof_payload)
    {
        return invalid();
    }

    let Ok(signature) = sign_ephemeral_low_s(&service.ephemeral, proof_payload.as_bytes()) else {
        return PublicError::Unavailable.into_response();
    };
    let response = QosPingResponse {
        version: API_VERSION,
        tvc_app_proof: AppProof {
            scheme: TVC_APP_PROOF_SCHEME.to_owned(),
            public_key: service.ephemeral.public_key().to_bytes(),
            proof_payload: proof_payload.to_owned(),
            signature,
        },
    };
    match jcs_serialize(&response) {
        Ok(body) => http::ok(body),
        Err(_) => PublicError::Unavailable.into_response(),
    }
}

/// Serves the enclave until SIGINT or SIGTERM.
pub async fn serve(listener: tokio::net::TcpListener, service: Service) -> io::Result<()> {
    axum::serve(listener, router(Arc::new(service)))
        .with_graceful_shutdown(async {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        })
        .await
}
