//! Minimal HTTP/1 server (`hyper`), route dispatch, request admission, and lifecycle.

pub(crate) mod limits;
pub(crate) mod ping;
pub(crate) mod response;

use std::convert::Infallible;
use std::error::Error as StdError;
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
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
enum Route {
    Health,
    Info,
    BootProof,
    Ping,
    Operations,
    DecryptionOperations,
}

fn parse_route(path: &str) -> Option<Route> {
    match path {
        "/health" => Some(Route::Health),
        "/v1/info" => Some(Route::Info),
        "/v1/boot-proof" => Some(Route::BootProof),
        "/v1/ping" => Some(Route::Ping),
        "/v1/operations" => Some(Route::Operations),
        "/v1/decryption/operations" => Some(Route::DecryptionOperations),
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
        ("GET", Route::Health) => {
            serve_get_json(
                body,
                service.health_json.as_deref(),
                PublicError::Unavailable,
            )
            .await
        }
        ("GET", Route::Info) => {
            serve_get_json(
                body,
                service.info_json.as_deref(),
                PublicError::InvalidRequest,
            )
            .await
        }
        ("GET", Route::BootProof) => {
            serve_get_json(
                body,
                service.boot_proof.as_deref(),
                PublicError::Unavailable,
            )
            .await
        }
        ("POST", Route::Ping | Route::Operations | Route::DecryptionOperations) => {
            handle_post(service, route, &parts.headers, body).await
        }
        _ => response::error(PublicError::MethodNotAllowed),
    }
}

async fn read_body_limited<B>(body: B, limit: usize) -> Result<Bytes, PublicError>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is::<LengthLimitError>() => Err(PublicError::RequestTooLarge),
        Err(_) => Err(PublicError::InvalidRequest),
    }
}

async fn serve_get_json<B>(
    body: B,
    serialized: Option<&str>,
    missing_error: PublicError,
) -> Response<ResponseBody>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    if let Err(err) = read_body_limited(body, 0).await {
        return response::error(err);
    }
    match serialized {
        Some(json) => response::ok(json.to_owned()),
        None => response::error(missing_error),
    }
}

async fn handle_post<B>(
    service: Arc<Service>,
    route: Route,
    headers: &HeaderMap,
    body: B,
) -> Response<ResponseBody>
where
    B: HttpBody,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    if !has_json_content_type(headers) {
        return response::error(PublicError::InvalidRequest);
    }
    if matches!(route, Route::DecryptionOperations) && service.boot_proof.is_none() {
        return response::error(PublicError::Unavailable);
    }
    let Ok(project_id) = extract_project_id(headers) else {
        return response::error(PublicError::InvalidRequest);
    };
    let Some(permit) = service.limits.try_acquire(project_id) else {
        return response::error(PublicError::RateLimited);
    };
    let Ok(max_ops) = usize::try_from(
        service
            .info
            .max_encrypted_request_bytes
            .min(MAX_ENCRYPTED_REQUEST_BYTES),
    ) else {
        return response::error(PublicError::Unavailable);
    };
    let body_limit = if matches!(route, Route::Ping) {
        max_ops.min(ping::MAX_PING_BODY_BYTES)
    } else {
        max_ops
    };
    let body = match read_body_limited(body, body_limit).await {
        Ok(bytes) => bytes,
        Err(err) => return response::error(err),
    };

    // Move the in-flight permit into the blocking task so client disconnects
    // cannot release the slot while cryptography is still running.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match route {
            Route::Ping => ping::handle(&service, &body),
            Route::Operations => match ops::execute(&service, &body) {
                Ok(encrypted) => response::ok_no_store(encrypted),
                Err(error) => response::operation_error(error),
            },
            Route::DecryptionOperations => {
                let Some(boot_proof) = service.boot_proof.as_deref() else {
                    return response::error(PublicError::Unavailable);
                };
                match ops::execute(&service, &body) {
                    Ok(encrypted) => response::ok_no_store(response::compose_operated(
                        &encrypted,
                        boot_proof.as_bytes(),
                    )),
                    Err(error) => response::operation_error(error),
                }
            }
            Route::Health | Route::Info | Route::BootProof => unreachable!(),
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
        .is_some_and(|value| value.trim() == "application/json")
}

/// Serves HTTP/1 until SIGINT or SIGTERM, refreshing the NSM clock anchor
/// in the background when running with a live NSM provider.
pub async fn serve(listener: tokio::net::TcpListener, service: Service) -> io::Result<()> {
    let service = Arc::new(service);
    let refresh_task = service.clock.nsm_clock().map(|clock| {
        tokio::spawn(async move {
            let start = tokio::time::Instant::now() + NSM_REFRESH_INTERVAL;
            let mut ticker = tokio::time::interval_at(start, NSM_REFRESH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let clock = Arc::clone(&clock);
                let _ = tokio::task::spawn_blocking(move || clock.refresh_once()).await;
            }
        })
    });

    let mut http1 = http1::Builder::new();
    http1
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let graceful = GracefulShutdown::new();

    let mut shutdown = std::pin::pin!(shutdown_signal());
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
                tokio::spawn(async move {
                    let _ = conn.await;
                });
            }
        }
    }

    if let Some(handle) = refresh_task {
        handle.abort();
    }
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
