//! Enclave HTTP surface (`/health`, `/v1/decryption/operations`, `/v1/decryption/request-key`) and body ceiling tests (INV-07, INV-08, INV-22, INV-25).

use std::sync::Arc;
use std::time::Duration;

use http::header::CONTENT_TYPE;
use http::{Request, StatusCode};
use qos_p256::P256Pair;
use spr_decryption_wire::constants::MAX_ENCRYPTED_REQUEST_BYTES;

use crate::enclave::Service;
use crate::http::limits::ConcurrencyLimits;
use crate::tests::testing;

fn service() -> Arc<Service> {
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    Arc::new(testing::service(testing::release(), ephemeral, quorum))
}

#[tokio::test]
async fn health_is_exact() {
    let service = service();
    let response = testing::send(
        &service,
        Request::get("/health").body(testing::empty_body()).unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(testing::body(response).await, r#"{"status":"Healthy"}"#);
}

#[tokio::test]
async fn operations_rejects_oversized_body() {
    let service = service();
    let response = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(vec![
                0u8;
                MAX_ENCRYPTED_REQUEST_BYTES
                    as usize
                    + 1
            ]))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        testing::body(response).await,
        r#"{"error":"RequestTooLarge"}"#
    );
}

/// A request body that never sends a byte.
struct StalledBody;

impl http_body::Body for StalledBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_body_times_out_after_60_seconds_and_frees_its_in_flight_slot() {
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let limits = ConcurrencyLimits {
        max_in_flight: 1,
        max_in_flight_per_project: 1,
    };
    let service = Arc::new(
        testing::service(testing::release(), ephemeral, quorum)
            .with_concurrency_limits(limits)
            .unwrap(),
    );
    let started = tokio::time::Instant::now();
    let stalled = tokio::spawn(crate::http::handle_request(
        Arc::clone(&service),
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(StalledBody)
            .unwrap(),
    ));

    // The slot is taken before the body is read, and held while it stalls.
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(service.limits.try_acquire(None).is_none());

    let response = stalled.await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(60));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        testing::body(response).await,
        r#"{"error":"InvalidRequest"}"#
    );
    assert!(service.limits.try_acquire(None).is_some());
}

#[tokio::test]
async fn every_other_request_gets_a_generic_json_error() {
    let service = service();
    let request = |method: &str, path: &str, content_type: &str, body: Vec<u8>| {
        let mut request = Request::builder().method(method).uri(path);
        if !content_type.is_empty() {
            request = request.header(CONTENT_TYPE, content_type);
        }
        request.body(testing::bytes_body(body)).unwrap()
    };
    let json = "application/json";
    let not_allowed = (StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed");
    let not_found = (StatusCode::NOT_FOUND, "NotFound");
    let invalid = (StatusCode::BAD_REQUEST, "InvalidRequest");
    let cases = [
        (
            request("GET", "/v1/decryption/operations", "", Vec::new()),
            not_allowed,
        ),
        (request("POST", "/health", json, Vec::new()), not_allowed),
        (
            request("POST", "/v1/decryption/request-key", json, Vec::new()),
            not_allowed,
        ),
        (request("GET", "/v1/unknown", "", Vec::new()), not_found),
        (request("POST", "/", json, Vec::new()), not_found),
        (
            request(
                "POST",
                "/v1/decryption/operations",
                "text/plain",
                Vec::new(),
            ),
            invalid,
        ),
        (
            request("GET", "/health", "", b"x".to_vec()),
            (StatusCode::PAYLOAD_TOO_LARGE, "RequestTooLarge"),
        ),
        (
            request("GET", "/v1/decryption/request-key", "", b"x".to_vec()),
            (StatusCode::PAYLOAD_TOO_LARGE, "RequestTooLarge"),
        ),
    ];
    for (request, (status, error)) in cases {
        let target = format!("{} {}", request.method(), request.uri());
        let response = testing::send(&service, request).await;
        assert_eq!(response.status(), status, "{target}");
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(
            testing::body(response).await,
            format!(r#"{{"error":"{error}"}}"#),
            "{target}"
        );
    }
}
