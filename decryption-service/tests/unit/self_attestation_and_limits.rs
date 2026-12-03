//! Enclave self-attested Boot Proof, NSM-anchored clock, and concurrency-limit tests.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_nsm::mock::{MockNsm, MOCK_ATTESTATION_DOC_TIMESTAMP, MOCK_SECONDS_SINCE_EPOCH};
use qos_nsm::types::{NsmErrorCode, NsmRequest, NsmResponse};
use qos_nsm::{nitro, NsmProvider};
use qos_p256::P256Pair;
use spr_decryption_wire::constants::API_VERSION;
use spr_decryption_wire::decryption_service::{
    decrypt_message, service_request_digest, view_grant_digest, view_grant_message,
    ServiceOperation, ServiceRequest, ViewGrant,
};
use spr_decryption_wire::encoding::{encode_lower_hex, jcs_serialize, parse_strict_json};
use spr_decryption_wire::types::EncryptedResponse;
use tower::ServiceExt as _;

use crate::enclave::clock::{EnclaveClock, NsmClock, NSM_MAX_STALENESS};
use crate::enclave::Service;
use crate::http::limits::{ConcurrencyLimits, PROJECT_ID_HEADER};
use crate::http::router;
use crate::tests::testing;

const ENVELOPE: &[u8] = include_bytes!("../fixtures/qos-0.12.1-manifest-envelope.json");
const EPHEMERAL_SEED: u8 = 0x22;
const QUORUM_SEED: u8 = 0x11;

struct FixtureDir(PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn attested_service(nsm: Arc<dyn NsmProvider>, max_staleness: Duration) -> Service {
    let id = encode_lower_hex(&*qos_p256::bytes_os_rng::<16>());
    let dir = std::env::temp_dir().join(format!("decryption-service-self-attest-{id}"));
    fs::create_dir(&dir).unwrap();
    let dir = FixtureDir(dir);
    let path = |name: &str| dir.0.join(name.trim_start_matches('/'));
    let ephemeral = path(EPHEMERAL_KEY_FILE);
    let quorum = path(QUORUM_FILE);
    let manifest = path(MANIFEST_FILE);
    fs::write(&ephemeral, encode_lower_hex(&[EPHEMERAL_SEED; 32])).unwrap();
    fs::write(&quorum, encode_lower_hex(&[QUORUM_SEED; 32])).unwrap();
    fs::write(&manifest, ENVELOPE).unwrap();

    Service::load_from(
        testing::release(),
        &ephemeral,
        &quorum,
        &manifest,
        &[],
        nsm,
        max_staleness,
    )
    .unwrap()
}

fn base58(key: &SigningKey) -> String {
    solana_pubkey::Pubkey::new_from_array(key.verifying_key().to_bytes()).to_string()
}

fn public_keys_body(service: &Service, response_secret: &[u8; 32]) -> String {
    let owner = SigningKey::from_bytes(&[7; 32]);
    let request = ServiceRequest {
        version: API_VERSION,
        request_id: [0x33; 32],
        quorum_key_id: service.info.quorum_key_id.clone(),
        quorum_key_epoch: service.info.quorum_key_epoch,
        client_response_public_key: testing::response_key(response_secret)
            .public_key()
            .to_bytes()
            .to_vec(),
        operation: ServiceOperation::PublicKeys {
            address: base58(&owner),
        },
    };
    let plaintext = jcs_serialize(&request).unwrap();
    let encrypted = testing::encrypt_request(&service.info, &plaintext);
    jcs_serialize(&encrypted).unwrap()
}

fn decrypt_body(
    service: &Service,
    signer: &SigningKey,
    grant: Option<ViewGrant>,
    response_secret: &[u8; 32],
) -> String {
    let mut request = ServiceRequest {
        version: API_VERSION,
        request_id: [0x44; 32],
        quorum_key_id: service.info.quorum_key_id.clone(),
        quorum_key_epoch: service.info.quorum_key_epoch,
        client_response_public_key: testing::response_key(response_secret)
            .public_key()
            .to_bytes()
            .to_vec(),
        operation: ServiceOperation::Decrypt {
            signer: base58(signer),
            signature: [0; 64],
            items: Vec::new(),
            grant: grant.map(Box::new),
        },
    };
    let digest = service_request_digest(&request).unwrap();
    let message = decrypt_message(
        &signer.verifying_key().to_bytes(),
        service.info.network,
        &digest,
    );
    let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
        unreachable!();
    };
    *signature = signer.sign(&message).to_bytes();
    let plaintext = jcs_serialize(&request).unwrap();
    let encrypted = testing::encrypt_request(&service.info, &plaintext);
    jcs_serialize(&encrypted).unwrap()
}

fn signed_grant(
    service: &Service,
    owner: &SigningKey,
    grantee: &SigningKey,
    not_before_ms: u64,
    expiry_ms: u64,
) -> ViewGrant {
    let mut grant = ViewGrant {
        owner: base58(owner),
        grantee: base58(grantee),
        network: service.info.network,
        quorum_key_id: service.info.quorum_key_id.clone(),
        quorum_key_epoch: service.info.quorum_key_epoch,
        not_before_ms,
        expiry_ms,
        signature: [0; 64],
    };
    grant.signature = owner
        .sign(&view_grant_message(
            &owner.verifying_key().to_bytes(),
            &view_grant_digest(&grant).unwrap(),
        ))
        .to_bytes();
    grant
}

#[tokio::test]
async fn decryption_operations_bundles_verified_self_attested_boot_proof() {
    let nsm = Arc::new(MockNsm::new());
    let root_ca = nsm.attestation_root_ca_der();
    let service = Arc::new(attested_service(nsm, NSM_MAX_STALENESS));
    let response_secret = [0x99; 32];
    let body = public_keys_body(&service, &response_secret);
    let app = router(Arc::clone(&service));

    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "11111111-2222-3333-4444-555555555555")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");

    let text = testing::body(response).await;
    let parsed: serde_json::Value = parse_strict_json(&text).unwrap();
    let object = parsed.as_object().unwrap();
    assert_eq!(object.len(), 2);
    assert!(object.contains_key("response"));
    assert!(object.contains_key("bootProof"));

    // Response opens with the replica's ephemeral key and matches the client contract.
    let response_json = serde_json::to_string(&object["response"]).unwrap();
    let _: EncryptedResponse = parse_strict_json(&response_json).unwrap();
    let (payload, plaintext) = testing::open_response(
        &service.ephemeral.public_key().to_bytes(),
        &response_json,
        &response_secret,
    );
    assert_eq!(payload.request_id, [0x33; 32]);
    assert!(!plaintext.is_empty());

    // Boot Proof verifies against the NSM root CA and binds manifest + ephemeral key.
    let boot = object["bootProof"].as_object().unwrap();
    assert_eq!(boot.len(), 3);
    let doc_bytes = STANDARD
        .decode(boot["awsAttestationDocB64"].as_str().unwrap())
        .unwrap();
    let doc =
        nitro::attestation_doc_from_der(&doc_bytes, &root_ca, MOCK_SECONDS_SINCE_EPOCH).unwrap();
    assert_eq!(
        doc.user_data.as_deref().map(Vec::as_slice),
        Some(service.info.manifest_digest.as_slice())
    );
    assert_eq!(
        doc.public_key.as_deref().map(Vec::as_slice),
        Some(service.ephemeral.public_key().to_bytes().as_slice())
    );
    assert_eq!(doc.nonce, None);
    assert_eq!(doc.timestamp, MOCK_ATTESTATION_DOC_TIMESTAMP);
    assert_eq!(
        boot["ephemeralPublicKeyHex"].as_str().unwrap(),
        encode_lower_hex(&service.ephemeral.public_key().to_bytes())
    );
    assert_eq!(
        STANDARD
            .decode(boot["qosManifestEnvelopeB64"].as_str().unwrap())
            .unwrap(),
        ENVELOPE
    );

    // GET /v1/boot-proof serves the identical Boot Proof JSON.
    let direct = app
        .oneshot(Request::get("/v1/boot-proof").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(direct.status(), StatusCode::OK);
    let direct_json: serde_json::Value = parse_strict_json(&testing::body(direct).await).unwrap();
    assert_eq!(direct_json, object["bootProof"]);
}

#[tokio::test]
async fn unattested_service_fails_closed_on_boot_proof_routes_and_serves_operations() {
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let info = testing::release().service_info([0x22; 32], [0x33; 32], &quorum);
    let service = Arc::new(Service::new(info, ephemeral, quorum));
    let body = public_keys_body(&service, &[0x77; 32]);
    let app = router(Arc::clone(&service));

    let boot_proof = app
        .clone()
        .oneshot(Request::get("/v1/boot-proof").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(boot_proof.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        testing::body(boot_proof).await,
        r#"{"error":"Unavailable"}"#
    );

    let hosted = app
        .clone()
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hosted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(testing::body(hosted).await, r#"{"error":"Unavailable"}"#);

    let direct = app
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct.status(), StatusCode::OK);
    assert_eq!(direct.headers()[CACHE_CONTROL], "no-store");
}

struct ControllableNsm {
    now_ms: AtomicU64,
    fail: AtomicBool,
}

impl ControllableNsm {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
            fail: AtomicBool::new(false),
        }
    }
}

impl NsmProvider for ControllableNsm {
    fn nsm_process_request(&self, _: NsmRequest) -> NsmResponse {
        NsmResponse::Error(NsmErrorCode::InternalError)
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(nitro::AttestError::UnexpectedNsmResponse(
                NsmResponse::Error(NsmErrorCode::InternalError),
            ));
        }
        Ok(self.now_ms.load(Ordering::Relaxed))
    }
}

#[tokio::test]
async fn nsm_clock_enforces_view_grant_windows_and_fails_closed_when_stale() {
    let base_ms: u64 = 1_700_000_000_000;
    let nsm = Arc::new(ControllableNsm::new(base_ms));
    let clock = Arc::new(
        NsmClock::new(
            Arc::clone(&nsm) as Arc<dyn NsmProvider>,
            base_ms,
            Instant::now(),
            Duration::from_secs(60),
        )
        .unwrap(),
    );

    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let info = testing::release().service_info([0x22; 32], [0x33; 32], &quorum);
    let service = Arc::new(
        Service::new(info, ephemeral, quorum).with_clock(EnclaveClock::nsm(Arc::clone(&clock))),
    );
    let owner = SigningKey::from_bytes(&[5; 32]);
    let grantee = SigningKey::from_bytes(&[9; 32]);
    let grant = signed_grant(
        &service,
        &owner,
        &grantee,
        base_ms - 10_000,
        base_ms + 60_000,
    );
    let grant_body = decrypt_body(&service, &grantee, Some(grant), &[0x55; 32]);
    let app = router(Arc::clone(&service));

    // Active within NSM time window (even though real wall time is years away).
    let ok = app
        .clone()
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(grant_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Advance NSM clock past expiry and refresh: the grant is now rejected.
    nsm.now_ms.store(base_ms + 120_000, Ordering::Relaxed);
    assert_eq!(clock.refresh_once().unwrap(), base_ms + 120_000);
    let expired = app
        .clone()
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(grant_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::BAD_REQUEST);

    // A transient NSM failure leaves the previous anchor intact.
    nsm.fail.store(true, Ordering::Relaxed);
    assert!(clock.refresh_once().is_err());
    assert!(clock.now_ms().unwrap() >= base_ms + 120_000);

    // Once stale past max_staleness, grant-delegated Decrypt fails closed (503)
    // while direct owner-signed Decrypt (which does not use a clock) still works.
    let stale_clock = Arc::new(
        NsmClock::new(
            Arc::clone(&nsm) as Arc<dyn NsmProvider>,
            base_ms,
            Instant::now(),
            Duration::from_millis(1),
        )
        .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(stale_clock.now_ms().is_err());

    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let info = testing::release().service_info([0x22; 32], [0x33; 32], &quorum);
    let stale_service =
        Arc::new(Service::new(info, ephemeral, quorum).with_clock(EnclaveClock::nsm(stale_clock)));
    let stale_grant = signed_grant(
        &stale_service,
        &owner,
        &grantee,
        base_ms - 10_000,
        base_ms + 60_000,
    );
    let stale_grant_body = decrypt_body(&stale_service, &grantee, Some(stale_grant), &[0x66; 32]);
    let owner_body = decrypt_body(&stale_service, &owner, None, &[0x66; 32]);
    let stale_app = router(stale_service);

    let failed_closed = stale_app
        .clone()
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(stale_grant_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failed_closed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        testing::body(failed_closed).await,
        r#"{"error":"Unavailable"}"#
    );

    let owner_ok = stale_app
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(owner_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn concurrency_limits_isolate_projects_and_enforce_global_cap() {
    assert!(
        attested_service(Arc::new(MockNsm::new()), NSM_MAX_STALENESS)
            .with_concurrency_limits(ConcurrencyLimits {
                max_in_flight: 0,
                max_in_flight_per_project: 1,
            })
            .is_err()
    );
    assert!(
        attested_service(Arc::new(MockNsm::new()), NSM_MAX_STALENESS)
            .with_concurrency_limits(ConcurrencyLimits {
                max_in_flight: 1,
                max_in_flight_per_project: 0,
            })
            .is_err()
    );

    let service = Arc::new(
        attested_service(Arc::new(MockNsm::new()), NSM_MAX_STALENESS)
            .with_concurrency_limits(ConcurrencyLimits {
                max_in_flight: 3,
                max_in_flight_per_project: 2,
            })
            .unwrap(),
    );
    let body = public_keys_body(&service, &[0x88; 32]);
    let app = router(Arc::clone(&service));

    // Saturate project-a's per-project cap (2).
    let p_a1 = service.limits.try_acquire(Some("project-a")).unwrap();
    let p_a2 = service.limits.try_acquire(Some("project-a")).unwrap();

    // Project A's 3rd request is rejected with 429 + Retry-After: 1.
    let limited_a = app
        .clone()
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "project-a")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_a.headers()[RETRY_AFTER], "1");
    assert_eq!(limited_a.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(testing::body(limited_a).await, r#"{"error":"RateLimited"}"#);

    // Project B is unaffected by Project A and succeeds.
    let ok_b = app
        .clone()
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "project-b")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_b.status(), StatusCode::OK);

    // Fill the remaining global slot (3/3): Project C hits the global cap.
    let p_b1 = service.limits.try_acquire(Some("project-b")).unwrap();
    let limited_global = app
        .clone()
        .oneshot(
            Request::post("/v1/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "project-c")
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(limited_global.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_global.headers()[RETRY_AFTER], "1");

    // Health, info, and boot-proof stay responsive while operations are saturated.
    for path in ["/health", "/v1/info", "/v1/boot-proof"] {
        let probe = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(probe.status(), StatusCode::OK, "{path}");
    }

    // Dropping permits restores admission immediately.
    drop(p_a1);
    drop(p_a2);
    drop(p_b1);
    let recovered = app
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "project-a")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_or_duplicate_project_id_header_is_refused() {
    let service = Arc::new(attested_service(
        Arc::new(MockNsm::new()),
        NSM_MAX_STALENESS,
    ));
    let body = public_keys_body(&service, &[0x42; 32]);
    let app = router(service);

    let too_long = "a".repeat(65);
    for invalid in ["", "bad_underscore", "has space", "bad/slash", &too_long] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/v1/decryption/operations")
                    .header(CONTENT_TYPE, "application/json")
                    .header(PROJECT_ID_HEADER, invalid)
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid:?}");
        assert_eq!(
            testing::body(response).await,
            r#"{"error":"InvalidRequest"}"#
        );
    }

    let duplicate = app
        .oneshot(
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, "project-a")
                .header(PROJECT_ID_HEADER, "project-b")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        testing::body(duplicate).await,
        r#"{"error":"InvalidRequest"}"#
    );
}
