//! Minimal HTTP/1 server (`hyper`), route dispatch, request admission, and lifecycle.

pub(crate) mod limits;
pub(crate) mod response;

use std::convert::Infallible;
use std::error::Error as StdError;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Request, Response};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use spr_decryption_wire::constants::MAX_ENCRYPTED_REQUEST_BYTES;

use crate::enclave::clock::NSM_REFRESH_INTERVAL;
use crate::enclave::Service;
use crate::error::PublicError;
use crate::http::limits::extract_project_id;
use crate::http::response::ResponseBody;
use crate::ops;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounds how long a request may hold its in-flight permit while its body trickles in.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounds a whole connection, so a peer that never reads its response cannot pin it in memory.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_JSON: &[u8] = br#"{"status":"Healthy"}"#;

#[derive(Clone, Copy)]
enum Route {
    Health,
    Operations,
    RequestKey,
}

fn parse_route(path: &str) -> Option<Route> {
    match path {
        "/health" => Some(Route::Health),
        "/v1/decryption/operations" => Some(Route::Operations),
        "/v1/decryption/request-key" => Some(Route::RequestKey),
        _ => None,
    }
}

pub(crate) async fn handle_request<B>(
    service: Arc<Service>,
    request: Request<B>,
) -> Response<ResponseBody>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let (parts, body) = request.into_parts();
    let Some(route) = parse_route(parts.uri.path()) else {
        return response::error(PublicError::NotFound);
    };
    match (parts.method.as_str(), route) {
        ("GET", Route::Health) => match read_body_limited(body, 0).await {
            Ok(_) => response::ok(HEALTH_JSON),
            Err(err) => response::error(err),
        },
        ("GET", Route::RequestKey) => {
            let Some(attested) = &service.attested else {
                return response::error(PublicError::Unavailable);
            };
            match read_body_limited(body, 0).await {
                Ok(_) => response::ok(attested.request_key_answer.clone()),
                Err(err) => response::error(err),
            }
        }
        ("POST", Route::Operations) => handle_operations(service, &parts.headers, body).await,
        _ => response::error(PublicError::MethodNotAllowed),
    }
}

async fn read_body_limited<B>(body: B, limit: usize) -> Result<Bytes, PublicError>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    match tokio::time::timeout(BODY_READ_TIMEOUT, Limited::new(body, limit).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) if err.is::<LengthLimitError>() => Err(PublicError::RequestTooLarge),
        Ok(Err(_)) | Err(_) => Err(PublicError::InvalidRequest),
    }
}

async fn handle_operations<B>(
    service: Arc<Service>,
    headers: &HeaderMap,
    body: B,
) -> Response<ResponseBody>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let Some(attested) = service.attested.clone() else {
        return response::error(PublicError::Unavailable);
    };
    if !has_json_content_type(headers) {
        return response::error(PublicError::InvalidRequest);
    }
    let Ok(project_id) = extract_project_id(headers) else {
        return response::error(PublicError::InvalidRequest);
    };
    let Some(permit) = service.limits.try_acquire(project_id) else {
        return response::error(PublicError::RateLimited);
    };
    let body = match read_body_limited(body, MAX_ENCRYPTED_REQUEST_BYTES as usize).await {
        Ok(bytes) => bytes,
        Err(err) => return response::error(err),
    };

    // Move the in-flight permit into the blocking task so client disconnects
    // cannot release the slot while cryptography is still running.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match ops::execute(&service, &body) {
            Ok(encrypted) => {
                response::ok_no_store(response::compose_operated(&encrypted, &attested.boot_proof))
            }
            Err(error) => response::error(error.into()),
        }
    })
    .await
    .unwrap_or_else(|_| response::error(PublicError::Unavailable))
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
}

/// Serves HTTP/1 until SIGINT or SIGTERM, refreshing the NSM clock anchor in the background.
pub async fn serve(listener: tokio::net::TcpListener, service: Service) -> io::Result<()> {
    serve_until(listener, Arc::new(service), shutdown_signal()).await
}

/// [`serve`] with the shutdown trigger as a parameter, so tests can stop it without a signal.
pub(crate) async fn serve_until(
    listener: tokio::net::TcpListener,
    service: Arc<Service>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let clock = Arc::clone(&service.clock);
    let refresh_task = tokio::spawn(async move {
        let start = tokio::time::Instant::now() + NSM_REFRESH_INTERVAL;
        let mut ticker = tokio::time::interval_at(start, NSM_REFRESH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let clock = Arc::clone(&clock);
            let _ = tokio::task::spawn_blocking(move || clock.refresh_once()).await;
        }
    });

    let mut http1 = http1::Builder::new();
    // hyper also applies the header timeout to idle keep-alive connections, and closing a
    // connection the ingress is about to reuse costs that request a 502. One connection per
    // request avoids the race whatever the ingress idle window is.
    http1
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .keep_alive(false);
    let graceful = GracefulShutdown::new();

    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, _) = match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        if !is_transient_accept_error(&err) {
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        }
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let service = Arc::clone(&service);
                let conn = http1.serve_connection(
                    io,
                    service_fn(move |request| {
                        let service = Arc::clone(&service);
                        async move { Ok::<_, Infallible>(handle_request(service, request).await) }
                    }),
                );
                let conn = graceful.watch(conn);
                tokio::spawn(tokio::time::timeout(CONNECTION_TIMEOUT, conn));
            }
        }
    }

    refresh_task.abort();
    let _ = tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, graceful.shutdown()).await;
    Ok(())
}

async fn shutdown_signal() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}
