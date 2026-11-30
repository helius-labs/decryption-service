//! Production async HTTP/1.1 data-plane reverse proxy into the Nitro enclave
//! (`AF_VSOCK` on Linux or TCP loopback in dev/tests), replacing `socat`.
//!
//! Enforces:
//! - Readiness gating on `/health`: returns 503 until the enclave is both
//!   `QuorumKeyProvisioned` (verified Boot Proof cached) AND the enclave app
//!   responds 200 to `/health`
//! - Bounded in-flight concurrency (`Semaphore`)
//! - Per-request timeout
//! - Request and response body size caps

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::server::HostState;

/// Where the enclave's HTTP application (`spr-tvc-decryption-service`) listens.
#[derive(Debug, Clone)]
pub enum AppUpstream {
    #[cfg(target_os = "linux")]
    Vsock {
        cid: u32,
        port: u32,
    },
    Tcp(SocketAddr),
}

#[derive(Debug, Clone)]
pub struct AppProxyConfig {
    pub upstream: AppUpstream,
    pub max_in_flight: usize,
    pub request_timeout: Duration,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
}

pub struct AppProxyState {
    pub host: Arc<HostState>,
    pub config: AppProxyConfig,
    pub semaphore: Arc<Semaphore>,
}

impl AppProxyState {
    pub fn new(host: Arc<HostState>, config: AppProxyConfig) -> Arc<Self> {
        let semaphore = Arc::new(Semaphore::new(config.max_in_flight.max(1)));
        Arc::new(Self {
            host,
            config,
            semaphore,
        })
    }
}

const MAX_PING_BODY_BYTES: usize = 4_096;

pub fn router(state: Arc<AppProxyState>) -> Router {
    let body_limit = state.config.max_request_bytes;
    Router::new()
        .route("/health", get(health))
        .route("/v1/info", get(proxy_get_info))
        .route("/v1/ping", post(proxy_post_ping))
        .route("/v1/operations", post(proxy_post_operations))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state)
}

/// Readiness probe for the ALB target group:
/// returns 200 ONLY when a verified Boot Proof is cached (enclave is
/// `QuorumKeyProvisioned`) AND the enclave app `/health` responds 200.
async fn health(State(state): State<Arc<AppProxyState>>) -> Response {
    if !state.host.is_ready() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            r#"{"status":"not_provisioned"}"#,
        )
            .into_response();
    }
    match forward_request(
        &state.config,
        Method::GET,
        "/health",
        HeaderMap::new(),
        Bytes::new(),
    )
    .await
    {
        Ok((status, content_type, body)) if status.is_success() => {
            (status, [(header::CONTENT_TYPE, content_type)], body).into_response()
        }
        Ok((status, _, _)) => {
            tracing::warn!(%status, "enclave app /health returned non-2xx");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                r#"{"status":"enclave_unhealthy"}"#,
            )
                .into_response()
        }
        Err(error) => {
            tracing::warn!(%error, "enclave app /health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                r#"{"status":"enclave_unreachable"}"#,
            )
                .into_response()
        }
    }
}

async fn proxy_get_info(State(state): State<Arc<AppProxyState>>, headers: HeaderMap) -> Response {
    proxy_checked(state, Method::GET, "/v1/info", headers, Bytes::new(), 0).await
}

async fn proxy_post_ping(
    State(state): State<Arc<AppProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let limit = state.config.max_request_bytes.min(MAX_PING_BODY_BYTES);
    proxy_checked(state, Method::POST, "/v1/ping", headers, body, limit).await
}

async fn proxy_post_operations(
    State(state): State<Arc<AppProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let limit = state.config.max_request_bytes;
    proxy_checked(state, Method::POST, "/v1/operations", headers, body, limit).await
}

async fn proxy_checked(
    state: Arc<AppProxyState>,
    method: Method,
    path: &str,
    headers: HeaderMap,
    body: Bytes,
    max_body_bytes: usize,
) -> Response {
    let Ok(_permit) = state.semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
            "enclave host concurrency limit reached",
        )
            .into_response();
    };
    if body.len() > max_body_bytes {
        return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
    }
    match forward_request(&state.config, method, path, headers, body).await {
        Ok((status, content_type, resp_body)) => {
            (status, [(header::CONTENT_TYPE, content_type)], resp_body).into_response()
        }
        Err(error) => {
            tracing::warn!(path, %error, "upstream enclave proxy error");
            (StatusCode::BAD_GATEWAY, "enclave upstream unavailable").into_response()
        }
    }
}

async fn forward_request(
    config: &AppProxyConfig,
    method: Method,
    path: &str,
    in_headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, HeaderValue, Bytes)> {
    let fut = async {
        let mut req_builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "enclave.internal")
            .header(header::CONNECTION, "close");
        if let Some(ct) = in_headers.get(header::CONTENT_TYPE) {
            req_builder = req_builder.header(header::CONTENT_TYPE, ct.clone());
        }
        if let Some(accept) = in_headers.get(header::ACCEPT) {
            req_builder = req_builder.header(header::ACCEPT, accept.clone());
        }
        let req = req_builder
            .body(Full::new(body))
            .context("build upstream HTTP request")?;

        let response = match &config.upstream {
            #[cfg(target_os = "linux")]
            AppUpstream::Vsock { cid, port } => {
                let addr = tokio_vsock::VsockAddr::new(*cid, *port);
                let stream = tokio_vsock::VsockStream::connect(addr)
                    .await
                    .with_context(|| format!("connect app vsock {cid}:{port}"))?;
                send_http1(TokioIo::new(stream), req).await?
            }
            AppUpstream::Tcp(addr) => {
                let stream = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connect app tcp {addr}"))?;
                send_http1(TokioIo::new(stream), req).await?
            }
        };

        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .cloned()
            .unwrap_or_else(|| HeaderValue::from_static("application/json"));

        // Stream response with strict byte cap to prevent OOM.
        let mut collected = Vec::new();
        let mut body_stream = response.into_body();
        while let Some(frame) = body_stream.frame().await {
            let frame = frame.context("read upstream HTTP body frame")?;
            if let Ok(chunk) = frame.into_data() {
                if collected.len().saturating_add(chunk.len()) > config.max_response_bytes {
                    anyhow::bail!(
                        "enclave response exceeded max_response_bytes ({})",
                        config.max_response_bytes
                    );
                }
                collected.extend_from_slice(&chunk);
            }
        }
        Ok((status, content_type, Bytes::from(collected)))
    };

    tokio::time::timeout(config.request_timeout, fut)
        .await
        .context("enclave upstream request timed out")?
}

async fn send_http1<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .context("HTTP/1.1 handshake with enclave failed")?;
    tokio::spawn(async move {
        if let Err(error) = conn.await {
            tracing::debug!(%error, "enclave HTTP/1.1 connection closed");
        }
    });
    sender
        .send_request(req)
        .await
        .context("send HTTP/1.1 request to enclave")
}

/// Helper for tests using axum `Router` without needing to construct `Body` manually.
pub fn empty_body() -> Body {
    Body::empty()
}
