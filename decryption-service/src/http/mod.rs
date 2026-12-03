//! HTTP router, request admission, and Axum server lifecycle.

pub(crate) mod limits;
pub(crate) mod ping;
pub(crate) mod response;

use std::io;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, Request, Response};
use axum::response::IntoResponse;
use axum::Router;
use spr_decryption_wire::constants::MAX_ENCRYPTED_REQUEST_BYTES;

use crate::enclave::clock::NSM_REFRESH_INTERVAL;
use crate::enclave::Service;
use crate::error::PublicError;
use crate::http::limits::extract_project_id;
use crate::ops;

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

pub(crate) fn router(service: Arc<Service>) -> Router {
    Router::new().fallback(dispatch).with_state(service)
}

async fn dispatch(State(service): State<Arc<Service>>, request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let Some(route) = parse_route(parts.uri.path()) else {
        return PublicError::NotFound.into_response();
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
        _ => PublicError::MethodNotAllowed.into_response(),
    }
}

async fn serve_get_json(
    body: Body,
    serialized: Option<&str>,
    missing_error: PublicError,
) -> Response<Body> {
    if to_bytes(body, 0).await.is_err() {
        return PublicError::RequestTooLarge.into_response();
    }
    match serialized {
        Some(json) => response::ok(json.to_owned()),
        None => missing_error.into_response(),
    }
}

async fn handle_post(
    service: Arc<Service>,
    route: Route,
    headers: &HeaderMap,
    body: Body,
) -> Response<Body> {
    if !has_json_content_type(headers) {
        return PublicError::InvalidRequest.into_response();
    }
    if matches!(route, Route::DecryptionOperations) && service.boot_proof.is_none() {
        return PublicError::Unavailable.into_response();
    }
    let Ok(project_id) = extract_project_id(headers) else {
        return PublicError::InvalidRequest.into_response();
    };
    let Some(permit) = service.limits.try_acquire(project_id) else {
        return PublicError::RateLimited.into_response();
    };
    let Ok(max_ops) = usize::try_from(
        service
            .info
            .max_encrypted_request_bytes
            .min(MAX_ENCRYPTED_REQUEST_BYTES),
    ) else {
        return PublicError::Unavailable.into_response();
    };
    let body_limit = if matches!(route, Route::Ping) {
        max_ops.min(ping::MAX_PING_BODY_BYTES)
    } else {
        max_ops
    };
    let Ok(body) = to_bytes(body, body_limit).await else {
        return PublicError::RequestTooLarge.into_response();
    };

    // Move the in-flight permit into the blocking task so client disconnects
    // cannot release the slot while cryptography is still running.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        match route {
            Route::Ping => ping::handle(&service, &body),
            Route::Operations => match ops::execute(&service, &body) {
                Ok(encrypted) => response::ok_no_store(encrypted),
                Err(error) => error.into_response(),
            },
            Route::DecryptionOperations => {
                let Some(boot_proof) = service.boot_proof.as_deref() else {
                    return PublicError::Unavailable.into_response();
                };
                match ops::execute(&service, &body) {
                    Ok(encrypted) => response::ok_no_store(response::compose_operated(
                        &encrypted,
                        boot_proof.as_bytes(),
                    )),
                    Err(error) => error.into_response(),
                }
            }
            Route::Health | Route::Info | Route::BootProof => unreachable!(),
        }
    })
    .await
    .unwrap_or_else(|_| PublicError::Unavailable.into_response())
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim() == "application/json")
}

/// Serves the enclave until SIGINT or SIGTERM, refreshing the NSM clock anchor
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

    let result = axum::serve(listener, router(service))
        .with_graceful_shutdown(async {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate.recv() => {},
            }
        })
        .await;

    if let Some(handle) = refresh_task {
        handle.abort();
    }
    result
}
