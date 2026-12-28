//! Enclave self-attested Boot Proof, NSM-anchored clock, and concurrency-limit tests (INV-23, INV-24, INV-25).

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{Request, StatusCode};
use qos_core::{EPHEMERAL_KEY_FILE, MANIFEST_FILE, QUORUM_FILE};
use qos_nsm::mock::{MockNsm, MOCK_ATTESTATION_DOC_TIMESTAMP, MOCK_SECONDS_SINCE_EPOCH};
use qos_nsm::types::{NsmErrorCode, NsmRequest, NsmResponse};
use qos_nsm::{nitro, NsmProvider};
use qos_p256::P256Pair;
use spr_decryption_wire::constants::{API_VERSION, TVC_APP_PROOF_SCHEME};
use spr_decryption_wire::crypto::verify_p256_message;
use spr_decryption_wire::encoding::{encode_lower_hex, jcs_serialize, parse_strict_json};
use spr_decryption_wire::frame::FramePublicKey;
use spr_decryption_wire::protocol::{
    decrypt_message, parse_canonical_request_key_proof_payload, service_request_digest,
    view_grant_digest, view_grant_message, AppProof, EncryptedResponse, KeyRecipient,
    ServiceOperation, ServiceRequest, ViewGrant,
};

use crate::enclave::clock::{NsmClock, NSM_MAX_STALENESS};
use crate::enclave::Service;
use crate::http::handle_request;
use crate::http::limits::{ConcurrencyLimits, PROJECT_ID_HEADER};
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
    bs58::encode(key.verifying_key().to_bytes()).into_string()
}

pub(super) fn encryption_keys_body(service: &Service, response_secret: &[u8; 32]) -> String {
    let owner = SigningKey::from_bytes(&[7; 32]);
    let request = ServiceRequest {
        version: API_VERSION,
        client_response_public_key: testing::response_key(response_secret)
            .public_key()
            .to_bytes(),
        operation: ServiceOperation::EncryptionKeys {
            recipients: vec![KeyRecipient {
                address: base58(&owner),
                tag: [0; 32],
            }],
        },
    };
    let plaintext = jcs_serialize(&request).unwrap();
    let encrypted = testing::encrypt_request(service, &plaintext);
    jcs_serialize(&encrypted).unwrap()
}

fn decrypt_body(
    service: &Service,
    signer: &SigningKey,
    grant: Option<ViewGrant>,
    response_secret: &[u8; 32],
) -> String {
    decrypt_body_signed_by(service, signer, signer, grant, response_secret)
}

/// A `Decrypt` naming `signer` that carries a signature made by `key`.
fn decrypt_body_signed_by(
    service: &Service,
    signer: &SigningKey,
    key: &SigningKey,
    grant: Option<ViewGrant>,
    response_secret: &[u8; 32],
) -> String {
    let mut request = ServiceRequest {
        version: API_VERSION,
        client_response_public_key: testing::response_key(response_secret)
            .public_key()
            .to_bytes(),
        operation: ServiceOperation::Decrypt {
            signer: base58(signer),
            signature: Vec::new(),
            items: Vec::new(),
            grant: grant.map(Box::new),
        },
    };
    let digest = service_request_digest(&request).unwrap();
    let message = decrypt_message(
        &signer.verifying_key().to_bytes(),
        service.release.network,
        &digest,
    );
    let ServiceOperation::Decrypt { signature, .. } = &mut request.operation else {
        unreachable!();
    };
    *signature = testing::sign(key, &message);
    let plaintext = jcs_serialize(&request).unwrap();
    let encrypted = testing::encrypt_request(service, &plaintext);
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
        network: service.release.network,
        not_before_ms,
        expiry_ms,
        signature: Vec::new(),
    };
    let message = view_grant_message(
        &owner.verifying_key().to_bytes(),
        &view_grant_digest(&grant).unwrap(),
    );
    grant.signature = testing::sign(owner, &message);
    grant
}

#[tokio::test]
async fn decryption_operations_bundles_verified_self_attested_boot_proof() {
    let nsm = Arc::new(MockNsm::new());
    let root_ca = nsm.attestation_root_ca_der();
    let service = Arc::new(attested_service(nsm, NSM_MAX_STALENESS));
    let response_secret = [0x99; 32];
    let body = encryption_keys_body(&service, &response_secret);

    let response = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "11111111-2222-3333-4444-555555555555")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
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
    let (_payload, plaintext) = testing::open_response(
        &service.ephemeral.public_key().to_bytes(),
        &response_json,
        &response_secret,
    );
    assert!(!plaintext.is_empty());

    // Boot Proof verifies against the NSM root CA and binds manifest + ephemeral key.
    let boot = object["bootProof"].as_object().unwrap();
    assert_eq!(boot.len(), 3);
    let doc_bytes = STANDARD
        .decode(boot["awsAttestationDocB64"].as_str().unwrap())
        .unwrap();
    let doc =
        nitro::attestation_doc_from_der(&doc_bytes, &root_ca, MOCK_SECONDS_SINCE_EPOCH).unwrap();
    let expected_manifest_digest = spr_decryption_wire::encoding::decode_lower_hex_array::<32>(
        "016748a03b94269ade9b75c7b4231a2940cc3c85aabade226a956ea80ab374b0",
    )
    .unwrap();
    assert_eq!(
        doc.user_data.as_deref().map(Vec::as_slice),
        Some(expected_manifest_digest.as_slice())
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
}

/// A `MockNsm` whose clock queries answer an hour after its attestation documents.
struct LaterClockNsm(MockNsm);

impl NsmProvider for LaterClockNsm {
    fn nsm_process_request(&self, request: NsmRequest) -> NsmResponse {
        self.0.nsm_process_request(request)
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        Ok(MOCK_ATTESTATION_DOC_TIMESTAMP + 3_600_000)
    }
}

/// The clock has moved an hour past the attestation, so only the Boot Proof's own timestamp
/// can match.
#[tokio::test]
async fn the_app_proof_carries_the_boot_proof_attestation_timestamp() {
    let service = Arc::new(attested_service(
        Arc::new(LaterClockNsm(MockNsm::new())),
        NSM_MAX_STALENESS,
    ));
    service.clock.refresh_once().unwrap();
    assert!(service.clock.now_ms().unwrap() >= MOCK_ATTESTATION_DOC_TIMESTAMP + 3_600_000);
    let response_secret = [0x99; 32];

    let response = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(encryption_keys_body(
                &service,
                &response_secret,
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let parsed: serde_json::Value = parse_strict_json(&testing::body(response).await).unwrap();
    let doc_bytes = STANDARD
        .decode(
            parsed["bootProof"]["awsAttestationDocB64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let doc = nitro::unsafe_attestation_doc_from_der(&doc_bytes).unwrap();
    let (payload, _) = testing::open_response(
        &service.ephemeral.public_key().to_bytes(),
        &serde_json::to_string(&parsed["response"]).unwrap(),
        &response_secret,
    );
    assert_eq!(doc.timestamp, MOCK_ATTESTATION_DOC_TIMESTAMP);
    assert_eq!(payload.timestamp_ms, doc.timestamp);
}

/// What an operator pins: the key this replica opens requests with, signed by its attested
/// ephemeral key, in bytes that do not change while it runs.
#[tokio::test]
async fn the_request_key_route_returns_the_key_under_the_replicas_proofs() {
    let service = Arc::new(attested_service(
        Arc::new(MockNsm::new()),
        NSM_MAX_STALENESS,
    ));
    let get = || async {
        let response = testing::send(
            &service,
            Request::get("/v1/decryption/request-key")
                .body(testing::empty_body())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        testing::body(response).await
    };
    let text = get().await;
    assert_eq!(get().await, text);

    let answer: serde_json::Value = parse_strict_json(&text).unwrap();
    assert_eq!(answer.as_object().unwrap().len(), 2);
    let boot_proof: serde_json::Value =
        serde_json::from_str(service.attested.as_ref().unwrap().boot_proof.get()).unwrap();
    assert_eq!(answer["bootProof"], boot_proof);

    let proof: AppProof = serde_json::from_value(answer["appProof"].clone()).unwrap();
    assert_eq!(proof.scheme, TVC_APP_PROOF_SCHEME);
    assert_eq!(proof.public_key, service.ephemeral.public_key().to_bytes());
    verify_p256_message(
        &proof.public_key[65..],
        proof.proof_payload.as_bytes(),
        &proof.signature,
    )
    .unwrap();
    let payload = parse_canonical_request_key_proof_payload(&proof.proof_payload).unwrap();
    assert_eq!(payload.r#type, "spr.decryption_service.request_key.v1");
    assert_eq!(payload.timestamp_ms, MOCK_ATTESTATION_DOC_TIMESTAMP);

    // A request sealed to the published key opens.
    let request_key = FramePublicKey::from_bytes(&payload.request_public_key).unwrap();
    assert_eq!(request_key, service.request_key.public_key());
}

#[tokio::test]
async fn an_unattested_service_has_no_request_key_to_show() {
    let service = Arc::new(testing::unattested_service(
        testing::release(),
        P256Pair::generate().unwrap(),
        P256Pair::generate().unwrap(),
    ));
    // The missing Boot Proof is found before the body is looked at.
    for body in [testing::empty_body(), testing::bytes_body("x")] {
        let request = Request::get("/v1/decryption/request-key")
            .body(body)
            .unwrap();
        let response = testing::send(&service, request).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(testing::body(response).await, r#"{"error":"Unavailable"}"#);
    }
}

#[tokio::test]
async fn unattested_service_fails_closed_on_decryption_operations() {
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let service = Arc::new(testing::unattested_service(
        testing::release(),
        ephemeral,
        quorum,
    ));
    let body = encryption_keys_body(&service, &[0x77; 32]);

    let hosted = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
    assert_eq!(hosted.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(testing::body(hosted).await, r#"{"error":"Unavailable"}"#);
}

pub(super) struct ControllableNsm {
    pub(super) now_ms: AtomicU64,
    fail: AtomicBool,
}

impl ControllableNsm {
    pub(super) fn new(now_ms: u64) -> Self {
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
    let service = Arc::new(Service {
        clock: Arc::clone(&clock),
        ..testing::service(testing::release(), ephemeral, quorum)
    });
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

    // Active within NSM time window (even though real wall time is years away).
    let ok = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(grant_body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(ok.status(), StatusCode::OK);

    // Advance NSM clock past expiry and refresh: the grant is now rejected.
    nsm.now_ms.store(base_ms + 120_000, Ordering::Relaxed);
    assert_eq!(clock.refresh_once().unwrap(), base_ms + 120_000);
    let expired = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(grant_body))
            .unwrap(),
    )
    .await;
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
    let stale_service = Arc::new(Service {
        clock: stale_clock,
        ..testing::service(testing::release(), ephemeral, quorum)
    });
    let stale_grant = signed_grant(
        &stale_service,
        &owner,
        &grantee,
        base_ms - 10_000,
        base_ms + 60_000,
    );
    let stale_grant_body = decrypt_body(&stale_service, &grantee, Some(stale_grant), &[0x66; 32]);
    let owner_body = decrypt_body(&stale_service, &owner, None, &[0x66; 32]);

    let failed_closed = testing::send(
        &stale_service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(stale_grant_body))
            .unwrap(),
    )
    .await;
    assert_eq!(failed_closed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        testing::body(failed_closed).await,
        r#"{"error":"Unavailable"}"#
    );

    let owner_ok = testing::send(
        &stale_service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(owner_body))
            .unwrap(),
    )
    .await;
    assert_eq!(owner_ok.status(), StatusCode::OK);
}

/// The status of a grantee `Decrypt` under a valid grant, signed by someone other than the
/// grantee, on a replica whose clock was last anchored at `captured_at`.
async fn forged_grantee_status(captured_at: Instant) -> StatusCode {
    let base_ms: u64 = 1_700_000_000_000;
    let clock = NsmClock::new(
        Arc::new(ControllableNsm::new(base_ms)),
        base_ms,
        captured_at,
        Duration::from_secs(60),
    )
    .unwrap();
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    let service = Arc::new(Service {
        clock: Arc::new(clock),
        ..testing::service(testing::release(), ephemeral, quorum)
    });
    let owner = SigningKey::from_bytes(&[5; 32]);
    let grantee = SigningKey::from_bytes(&[9; 32]);
    let grant = signed_grant(
        &service,
        &owner,
        &grantee,
        base_ms - 10_000,
        base_ms + 600_000,
    );
    let body = decrypt_body_signed_by(&service, &grantee, &owner, Some(grant), &[0x55; 32]);
    let response = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
    response.status()
}

#[tokio::test]
async fn a_stale_clock_answers_503_before_the_grantee_signature_is_checked() {
    let now = Instant::now();
    assert_eq!(forged_grantee_status(now).await, StatusCode::BAD_REQUEST);
    let stale = now.checked_sub(Duration::from_secs(61)).unwrap();
    assert_eq!(
        forged_grantee_status(stale).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// An NSM whose timestamp queries each take a scripted time on a scripted monotonic clock.
struct ScriptedNsm {
    /// Round-trip milliseconds and the timestamp returned (`None` fails the query).
    samples: Mutex<VecDeque<(u64, Option<u64>)>>,
    elapsed_ms: AtomicU64,
    queries: AtomicUsize,
}

impl NsmProvider for ScriptedNsm {
    fn nsm_process_request(&self, _: NsmRequest) -> NsmResponse {
        NsmResponse::Error(NsmErrorCode::InternalError)
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        let (round_trip_ms, timestamp) = self.samples.lock().unwrap().pop_front().unwrap();
        self.elapsed_ms.fetch_add(round_trip_ms, Ordering::Relaxed);
        self.queries.fetch_add(1, Ordering::Relaxed);
        timestamp.ok_or(nitro::AttestError::UnexpectedNsmResponse(
            NsmResponse::Error(NsmErrorCode::InternalError),
        ))
    }
}

const INITIAL_NSM_MS: u64 = 1_000_000;
/// How long before the test the scripted monotonic clock starts.
const SCRIPT_AGE: Duration = Duration::from_secs(10);

/// One refresh of a clock anchored at `INITIAL_NSM_MS` over `samples`: its result, how many
/// samples it took, and the time the clock reads afterwards.
fn refresh(samples: &[(u64, Option<u64>)]) -> (Result<u64, ()>, usize, u64) {
    let nsm = Arc::new(ScriptedNsm {
        samples: Mutex::new(samples.iter().copied().collect()),
        elapsed_ms: AtomicU64::new(0),
        queries: AtomicUsize::new(0),
    });
    let start = Instant::now().checked_sub(SCRIPT_AGE).unwrap();
    let clock = NsmClock::new(
        Arc::clone(&nsm) as Arc<dyn NsmProvider>,
        INITIAL_NSM_MS,
        Instant::now(),
        NSM_MAX_STALENESS,
    )
    .unwrap();
    let refreshed = clock
        .refresh_once_at(|| start + Duration::from_millis(nsm.elapsed_ms.load(Ordering::Relaxed)));
    (
        refreshed,
        nsm.queries.load(Ordering::Relaxed),
        clock.now_ms().unwrap(),
    )
}

#[test]
fn a_refresh_keeps_the_fastest_of_three_valid_samples() {
    // Three samples are taken, however good a fourth would be.
    let (refreshed, queries, _) = refresh(&[
        (300, Some(2_000_000)),
        (100, Some(3_000_000)),
        (200, Some(4_000_000)),
        (1, Some(5_000_000)),
    ]);
    assert_eq!((refreshed, queries), (Ok(3_000_000), 3));

    // A zero timestamp and a failed query are discarded even when they are the fastest.
    let (refreshed, ..) = refresh(&[(1, Some(0)), (900, Some(2_000_000)), (2, None)]);
    assert_eq!(refreshed, Ok(2_000_000));

    // A sample that took exactly 1 second is kept; a slower one is not.
    let (refreshed, ..) = refresh(&[
        (1_001, Some(2_000_000)),
        (1_000, Some(3_000_000)),
        (5_000, Some(4_000_000)),
    ]);
    assert_eq!(refreshed, Ok(3_000_000));

    // With no valid sample the refresh fails and the previous anchor stays.
    let (refreshed, queries, now_ms) =
        refresh(&[(1_001, Some(2_000_000)), (1, Some(0)), (1, None)]);
    assert_eq!((refreshed, queries), (Err(()), 3));
    assert!((INITIAL_NSM_MS..INITIAL_NSM_MS + 1_000).contains(&now_ms));
}

#[test]
fn a_refresh_moves_the_anchor_to_the_middle_of_the_round_trip() {
    let (refreshed, _, now_ms) = refresh(&[(1_000, Some(2_000_000)), (1, None), (1, None)]);
    assert_eq!(refreshed, Ok(2_000_000));
    // The sample started `SCRIPT_AGE` ago and took 1 second, so its timestamp is 9.5 seconds old.
    let since_anchor = now_ms - 2_000_000;
    assert!((9_500..9_990).contains(&since_anchor), "{since_anchor}");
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
    let body = encryption_keys_body(&service, &[0x88; 32]);

    // Saturate project-a's per-project cap (2).
    let p_a1 = service.limits.try_acquire(Some("project-a")).unwrap();
    let p_a2 = service.limits.try_acquire(Some("project-a")).unwrap();

    // Project A's 3rd request is rejected with 429 + Retry-After: 1.
    let limited_a = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "project-a")
            .body(testing::bytes_body(body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(limited_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_a.headers()[RETRY_AFTER], "1");
    assert_eq!(limited_a.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(testing::body(limited_a).await, r#"{"error":"RateLimited"}"#);

    // Project B is unaffected by Project A and succeeds.
    let ok_b = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "project-b")
            .body(testing::bytes_body(body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(ok_b.status(), StatusCode::OK);

    // Fill the remaining global slot (3/3): Project C hits the global cap.
    let p_b1 = service.limits.try_acquire(Some("project-b")).unwrap();
    let limited_global = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "project-c")
            .body(testing::bytes_body(body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(limited_global.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_global.headers()[RETRY_AFTER], "1");

    // Health stays responsive while operations are saturated.
    let probe = testing::send(
        &service,
        Request::get("/health").body(testing::empty_body()).unwrap(),
    )
    .await;
    assert_eq!(probe.status(), StatusCode::OK);

    // Dropping permits restores admission immediately.
    drop(p_a1);
    drop(p_a2);
    drop(p_b1);
    let recovered = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "project-a")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
    assert_eq!(recovered.status(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_or_duplicate_project_id_header_is_refused() {
    let service = Arc::new(attested_service(
        Arc::new(MockNsm::new()),
        NSM_MAX_STALENESS,
    ));
    let body = encryption_keys_body(&service, &[0x42; 32]);

    let too_long = "a".repeat(65);
    for invalid in ["", "bad_underscore", "has space", "bad/slash", &too_long] {
        let response = testing::send(
            &service,
            Request::post("/v1/decryption/operations")
                .header(CONTENT_TYPE, "application/json")
                .header(PROJECT_ID_HEADER, invalid)
                .body(testing::bytes_body(body.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{invalid:?}");
        assert_eq!(
            testing::body(response).await,
            r#"{"error":"InvalidRequest"}"#
        );
    }

    let duplicate = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .header(PROJECT_ID_HEADER, "project-a")
            .header(PROJECT_ID_HEADER, "project-b")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        testing::body(duplicate).await,
        r#"{"error":"InvalidRequest"}"#
    );
}

#[test]
fn a_replica_admits_256_requests_and_16_per_project_by_default() {
    let service = attested_service(Arc::new(MockNsm::new()), NSM_MAX_STALENESS);
    let admit = |project| service.limits.try_acquire(project);

    let project: Vec<_> = (0..16).map(|_| admit(Some("project-a")).unwrap()).collect();
    assert!(admit(Some("project-a")).is_none());
    let others: Vec<_> = (16..256).map(|_| admit(None).unwrap()).collect();
    assert!(admit(None).is_none());
    assert!(admit(Some("project-b")).is_none());

    drop((project, others));
    assert!(admit(Some("project-a")).is_some());
}

#[test]
fn an_in_flight_slot_outlives_its_caller_until_the_operation_ends() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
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
        // Hold the only blocking thread, so the operation cannot end before `finish` says so.
        let (finish, held) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || held.recv());

        let request = Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body("{}"))
            .unwrap();
        let caller = tokio::spawn(handle_request(Arc::clone(&service), request));
        while service.limits.try_acquire(None).is_some() {
            tokio::task::yield_now().await;
        }

        // The caller disconnects: hyper drops the request future.
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(service.limits.try_acquire(None).is_none());

        finish.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while service.limits.try_acquire(None).is_none() {
            assert!(Instant::now() < deadline, "the slot was never released");
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}
