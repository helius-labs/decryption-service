//! End-to-end integration and negative security tests for `spr-qos-host`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::{get, post};
use qos_core::handles::Handles;
use qos_core::io::SocketAddress;
use qos_core::protocol::msg::ProtocolMsg;
use qos_core::protocol::services::boot::{BridgeConfig, RestartPolicy};
use qos_core::reaper::Reaper;
use qos_nsm::mock::{MOCK_ROOT_CERT_DER, MockNsm};
use qos_nsm::nitro::PCR_SHA384_LEN;
use qos_nsm::types::NsmResponse;
use spr_qos_host::app_proxy::{self, AppProxyConfig, AppProxyState, AppUpstream};
use spr_qos_host::attestation::{
    FleetIdentity, WireBootProof, nitro_pcr3_for_iam_role, validate_production_manifest,
    verify_wire_boot_proof,
};
use spr_qos_host::auto_join::{AutoJoinConfig, run_auto_join};
use spr_qos_host::ceremony::{
    DEFAULT_QOS_COMMIT, ManifestBuildParams, OperatorPublicRecord, assemble_manifest,
    build_manifest, generate_operator_key, prepare_encrypted_share, sign_manifest_approval,
    split_new_quorum_seed,
};
use spr_qos_host::server::{HostState, boot_proof_router, control_router};
use spr_qos_host::transport::ControlClient;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

const IAM_ROLE_ARN: &str = "arn:aws:iam::558215002830:role/spr-qos-prod-host";
const PCR0: [u8; PCR_SHA384_LEN] = [0x10; PCR_SHA384_LEN];
const PCR1: [u8; PCR_SHA384_LEN] = [0x20; PCR_SHA384_LEN];
const PCR2: [u8; PCR_SHA384_LEN] = [0x30; PCR_SHA384_LEN];
const SECURITY_DOMAIN: &str = "4242424242424242424242424242424242424242424242424242424242424242";
const BOOT_PROOF_AUTH: &str = "Bearer boot-proof-secret-token-0123456789abcdef";
const CONTROL_AUTH: &str = "Bearer control-plane-secret-token-fedcba9876543210";

struct LocalReaperNode {
    _dir: TempDir,
    host_state: Arc<HostState>,
    boot_proof_url: String,
    control_url: String,
    _reaper_task: tokio::task::JoinHandle<()>,
}

async fn spawn_reaper_node(
    pcr0: [u8; PCR_SHA384_LEN],
    pcr1: [u8; PCR_SHA384_LEN],
    pcr2: [u8; PCR_SHA384_LEN],
    pcr3: [u8; PCR_SHA384_LEN],
) -> LocalReaperNode {
    spawn_reaper_node_with_peers(pcr0, pcr1, pcr2, pcr3, None).await
}

async fn spawn_reaper_node_with_peers(
    pcr0: [u8; PCR_SHA384_LEN],
    pcr1: [u8; PCR_SHA384_LEN],
    pcr2: [u8; PCR_SHA384_LEN],
    pcr3: [u8; PCR_SHA384_LEN],
    peers_file: Option<std::path::PathBuf>,
) -> LocalReaperNode {
    let dir = TempDir::new().expect("tempdir");
    let sock = dir.path().join("qos.sock");
    let handles = Handles::new(
        dir.path()
            .join("ephemeral.key")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("quorum.key").to_string_lossy().into_owned(),
        dir.path()
            .join("manifest.json")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("pivot.bin").to_string_lossy().into_owned(),
    );
    let nsm = MockNsm::new()
        .with_pcr(0, pcr0.to_vec())
        .with_pcr(1, pcr1.to_vec())
        .with_pcr(2, pcr2.to_vec())
        .with_pcr(3, pcr3.to_vec());

    let core_addr = SocketAddress::new_unix(sock.to_string_lossy().as_ref());
    let reaper_task = tokio::spawn(async move {
        Reaper::execute(&handles, Box::new(nsm), core_addr, None).await;
    });

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(sock.exists(), "Reaper socket did not bind");

    let control = ControlClient::new(SocketAddress::new_unix(&sock), Duration::from_secs(10));
    let host_state = HostState::with_peers(
        control,
        MOCK_ROOT_CERT_DER.to_vec(),
        Some(BOOT_PROOF_AUTH.to_owned()),
        Some(CONTROL_AUTH.to_owned()),
        Vec::new(),
        peers_file,
    );

    let bp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let boot_proof_url = format!("http://{}", bp_listener.local_addr().unwrap());
    let bp_state = Arc::clone(&host_state);
    tokio::spawn(async move {
        let _ = axum::serve(bp_listener, boot_proof_router(bp_state)).await;
    });

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_state = Arc::clone(&host_state);
    tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, control_router(ctrl_state)).await;
    });

    LocalReaperNode {
        _dir: dir,
        host_state,
        boot_proof_url,
        control_url,
        _reaper_task: reaper_task,
    }
}

fn sample_operators() -> (
    Vec<spr_qos_host::ceremony::OperatorPrivateKeyFile>,
    Vec<OperatorPublicRecord>,
) {
    let privs: Vec<_> = ["op-1", "op-2", "op-3"]
        .into_iter()
        .map(|a| generate_operator_key(a.to_owned()).unwrap())
        .collect();
    let pubs: Vec<_> = privs
        .iter()
        .map(|k| OperatorPublicRecord {
            alias: k.alias.clone(),
            public_key_hex: k.public_key_hex.clone(),
        })
        .collect();
    (privs, pubs)
}

fn sample_manifest(
    pivot: &[u8],
    quorum_pub_hex: &str,
    nonce: u32,
    release_id: &str,
    pubs: Vec<OperatorPublicRecord>,
) -> qos_core::protocol::services::boot::manifest::v2::ManifestV2 {
    build_manifest(ManifestBuildParams {
        pivot_bytes: pivot.to_vec(),
        pcr0: PCR0,
        pcr1: PCR1,
        pcr2: PCR2,
        iam_role_arn: IAM_ROLE_ARN.to_owned(),
        aws_root_certificate_der: MOCK_ROOT_CERT_DER.to_vec(),
        qos_commit: DEFAULT_QOS_COMMIT.to_owned(),
        namespace: "spr-decryption-devnet".to_owned(),
        quorum_public_key: hex::decode(quorum_pub_hex).unwrap(),
        nonce,
        threshold: 2,
        operators: pubs,
        network: "devnet".to_owned(),
        release_id: release_id.to_owned(),
        security_domain_id: SECURITY_DOMAIN.to_owned(),
        quorum_key_id: "spr-self-hosted-quorum-v1".to_owned(),
        quorum_key_epoch: 1,
        app_port: 3000,
    })
    .unwrap()
}

#[test]
fn production_manifest_validation_rejects_insecure_configs_and_bad_approvals() {
    let (privs, pubs) = sample_operators();
    let (quorum_pub, _) = split_new_quorum_seed(&pubs, 2).unwrap();
    let pivot = b"fake-tvc-app-v1";
    let base_manifest = sample_manifest(pivot, &quorum_pub, 1, "rel-1", pubs);
    let a0 = sign_manifest_approval(&base_manifest, &privs[0]).unwrap();
    let a1 = sign_manifest_approval(&base_manifest, &privs[1]).unwrap();

    // Valid 2-of-3 passes.
    let valid = assemble_manifest(base_manifest.clone(), vec![a0.clone(), a1.clone()]).unwrap();
    validate_production_manifest(&valid).unwrap();

    // Duplicate operator approval fails.
    assert!(assemble_manifest(base_manifest.clone(), vec![a0.clone(), a0.clone()]).is_err());

    // Insufficient approvals (1-of-2) fails.
    assert!(assemble_manifest(base_manifest.clone(), vec![a0.clone()]).is_err());

    // Tampered signature fails.
    let mut bad_sig = a1.clone();
    bad_sig.signature[0] ^= 0xff;
    assert!(assemble_manifest(base_manifest.clone(), vec![a0.clone(), bad_sig]).is_err());

    // debug_mode=true fails even with valid signatures.
    let mut debug_manifest = base_manifest.clone();
    debug_manifest.pivot.debug_mode = true;
    let d0 = sign_manifest_approval(&debug_manifest, &privs[0]).unwrap();
    let d1 = sign_manifest_approval(&debug_manifest, &privs[1]).unwrap();
    assert!(assemble_manifest(debug_manifest, vec![d0, d1]).is_err());

    // Non-Always restart policy fails.
    let mut restart_manifest = base_manifest.clone();
    restart_manifest.pivot.restart = RestartPolicy::Never;
    let r0 = sign_manifest_approval(&restart_manifest, &privs[0]).unwrap();
    let r1 = sign_manifest_approval(&restart_manifest, &privs[1]).unwrap();
    assert!(assemble_manifest(restart_manifest, vec![r0, r1]).is_err());

    // Single-signer threshold=1 fails in production.
    let mut single_sig = base_manifest.clone();
    single_sig.manifest_set.threshold = 1;
    let s0 = sign_manifest_approval(&single_sig, &privs[0]).unwrap();
    assert!(assemble_manifest(single_sig, vec![s0]).is_err());

    // Wrong bridge config (port 0) fails.
    let mut port_manifest = base_manifest;
    port_manifest.pivot.bridge_config = vec![BridgeConfig::Server {
        port: 0,
        host: "0.0.0.0".to_owned(),
    }];
    let p0 = sign_manifest_approval(&port_manifest, &privs[0]).unwrap();
    let p1 = sign_manifest_approval(&port_manifest, &privs[1]).unwrap();
    assert!(assemble_manifest(port_manifest, vec![p0, p1]).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_custody_ceremony_unattended_v1_to_v2_auto_join_and_route_isolation() {
    let pcr3 = nitro_pcr3_for_iam_role(IAM_ROLE_ARN);
    let peers_dir = TempDir::new().unwrap();
    let node2_peers_file = peers_dir.path().join("peers.txt");
    let node1 = spawn_reaper_node(PCR0, PCR1, PCR2, pcr3).await;
    std::fs::write(&node2_peers_file, format!("{}\n", node1.boot_proof_url)).unwrap();
    let node2 = spawn_reaper_node_with_peers(PCR0, PCR1, PCR2, pcr3, Some(node2_peers_file)).await;

    let http = reqwest::Client::new();

    // Unprovisioned :3001/health MUST return 503 so ALB keeps it out of rotation.
    let unready_bp_health = http
        .get(format!("{}/health", node1.boot_proof_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unready_bp_health.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Boot-proof port MUST NOT expose /control/message or /control/status.
    let leaked = http
        .post(format!("{}/control/message", node1.boot_proof_url))
        .header(header::AUTHORIZATION, CONTROL_AUTH)
        .json(&ProtocolMsg::StatusRequest)
        .send()
        .await
        .unwrap();
    assert_eq!(leaked.status(), StatusCode::NOT_FOUND);

    // Boot-proof port MUST reject missing auth token.
    let unauth_bp = http
        .get(format!("{}/internal/boot-proof", node1.boot_proof_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_bp.status(), StatusCode::UNAUTHORIZED);

    // Control port MUST reject wrong auth token.
    let unauth_ctrl = http
        .get(format!("{}/control/status", node1.control_url))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_ctrl.status(), StatusCode::UNAUTHORIZED);

    // Invalid ephemeral key hex rejected with 400.
    let bad_hex = http
        .get(format!(
            "{}/internal/boot-proof/not-valid-hex",
            node1.boot_proof_url
        ))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hex.status(), StatusCode::BAD_REQUEST);

    // Split-custody 2-of-3 Shamir bootstrap on Node 1 (v1).
    let (privs, pubs) = sample_operators();
    let (quorum_pub, shares) = split_new_quorum_seed(&pubs, 2).unwrap();

    let pivot_v1 = b"spr-tvc-decryption-service-v1-elf-bytes".to_vec();
    let m1 = sample_manifest(&pivot_v1, &quorum_pub, 1, "spr-v1", pubs.clone());
    let env_v1 = assemble_manifest(
        m1.clone(),
        vec![
            sign_manifest_approval(&m1, &privs[0]).unwrap(),
            sign_manifest_approval(&m1, &privs[2]).unwrap(),
        ],
    )
    .unwrap();

    let boot_resp: ProtocolMsg = http
        .post(format!("{}/control/message", node1.control_url))
        .header(header::AUTHORIZATION, CONTROL_AUTH)
        .json(&ProtocolMsg::BootStandardRequest {
            manifest_envelope: Box::new(env_v1.clone()),
            pivot: pivot_v1,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let setup_doc = match boot_resp {
        ProtocolMsg::BootStandardResponse {
            nsm_response: NsmResponse::Attestation { document },
            ..
        } => document,
        other => panic!("unexpected BootStandardResponse: {other:?}"),
    };

    for (op_idx, expected_reconstructed) in [(0usize, false), (2usize, true)] {
        let (enc_share, approval) = prepare_encrypted_share(
            &setup_doc,
            &env_v1,
            MOCK_ROOT_CERT_DER,
            &privs[op_idx],
            &shares[op_idx],
        )
        .unwrap();
        let resp: ProtocolMsg = http
            .post(format!("{}/control/message", node1.control_url))
            .header(header::AUTHORIZATION, CONTROL_AUTH)
            .json(&ProtocolMsg::ProvisionRequest {
                share: enc_share,
                approval,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            resp,
            ProtocolMsg::ProvisionResponse {
                reconstructed: expected_reconstructed
            }
        );
    }

    // Background readiness sync hydrates Node 1 automatically once provisioned.
    assert!(node1.host_state.sync_readiness().await.unwrap());
    let ready_bp_health = http
        .get(format!("{}/health", node1.boot_proof_url))
        .send()
        .await
        .unwrap();
    assert_eq!(ready_bp_health.status(), StatusCode::OK);

    let bp1: WireBootProof = http
        .get(format!("{}/internal/boot-proof", node1.boot_proof_url))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bp1.ephemeral_public_key_hex.len(), 260);
    assert!(node1.host_state.is_ready());

    let bp1_by_key: WireBootProof = http
        .get(format!(
            "{}/internal/boot-proof/{}",
            node1.boot_proof_url, bp1.ephemeral_public_key_hex
        ))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bp1, bp1_by_key);

    let unknown_key = "04".repeat(130);
    let missing = http
        .get(format!(
            "{}/internal/boot-proof/{unknown_key}",
            node1.boot_proof_url
        ))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    // Unattended v1 -> v2 rolling upgrade via `run_auto_join` (ZERO Shamir shares!).
    let work = TempDir::new().unwrap();
    let pivot_v2_path = work.path().join("tvc_app_v2");
    let manifest_v2_path = work.path().join("manifest-v2.json");
    let pivot_v2 = b"spr-tvc-decryption-service-v2-upgraded-elf-bytes".to_vec();
    std::fs::write(&pivot_v2_path, &pivot_v2).unwrap();

    let m2 = sample_manifest(&pivot_v2, &quorum_pub, 2, "spr-v2", pubs);
    let env_v2 = assemble_manifest(
        m2.clone(),
        vec![
            sign_manifest_approval(&m2, &privs[1]).unwrap(),
            sign_manifest_approval(&m2, &privs[2]).unwrap(),
        ],
    )
    .unwrap();
    std::fs::write(
        &manifest_v2_path,
        serde_json::to_string_pretty(&env_v2).unwrap(),
    )
    .unwrap();

    let join_cfg = AutoJoinConfig {
        local_control_url: node2.control_url.clone(),
        local_boot_proof_url: node2.boot_proof_url.clone(),
        peer_control_urls: vec![node1.control_url.clone()],
        control_auth_header: Some(CONTROL_AUTH.to_owned()),
        boot_proof_auth_header: Some(BOOT_PROOF_AUTH.to_owned()),
        manifest_path: manifest_v2_path,
        pivot_path: pivot_v2_path,
        expected_pcr0: Some(PCR0),
        expected_pcr1: Some(PCR1),
        expected_pcr2: Some(PCR2),
        expected_iam_role_arn: Some(IAM_ROLE_ARN.to_owned()),
        root_ca_der: MOCK_ROOT_CERT_DER.to_vec(),
        provision_timeout: Duration::from_secs(15),
    };

    // Wrong pinned PCR0 must be rejected before touching any enclave.
    let mut wrong_pcr = join_cfg.clone();
    wrong_pcr.expected_pcr0 = Some([0xff; PCR_SHA384_LEN]);
    assert!(run_auto_join(&wrong_pcr).await.is_err());

    let outcome = run_auto_join(&join_cfg).await.expect("auto-join v1 -> v2");
    assert!(!outcome.already_provisioned);
    assert_eq!(
        outcome.source_peer.as_deref(),
        Some(node1.control_url.as_str())
    );
    assert_ne!(
        outcome.ephemeral_public_key_hex,
        bp1.ephemeral_public_key_hex
    );
    assert!(node2.host_state.is_ready());

    // Multi-node ALB lookup: querying Node 2 for Node 1's ephemeral key forwards
    // once to Node 1, verifies its Nitro attestation, caches it, and returns 200.
    let cross_node_bp: WireBootProof = http
        .get(format!(
            "{}/internal/boot-proof/{}",
            node2.boot_proof_url, bp1.ephemeral_public_key_hex
        ))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cross_node_bp, bp1);

    // Loop guard: unknown key with X-Qos-No-Forward returns 404 without looping.
    let no_forward_miss = http
        .get(format!(
            "{}/internal/boot-proof/{unknown_key}",
            node2.boot_proof_url
        ))
        .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
        .header("x-qos-no-forward", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(no_forward_miss.status(), StatusCode::NOT_FOUND);

    // Idempotent second run succeeds without touching peers.
    let outcome2 = run_auto_join(&join_cfg)
        .await
        .expect("idempotent auto-join");
    assert!(outcome2.already_provisioned);
    assert_eq!(
        outcome2.ephemeral_public_key_hex,
        outcome.ephemeral_public_key_hex
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_app_proxy_gates_readiness_forwards_requests_and_enforces_caps() {
    let pcr3 = nitro_pcr3_for_iam_role(IAM_ROLE_ARN);
    let node = spawn_reaper_node(PCR0, PCR1, PCR2, pcr3).await;

    let mock_app = Router::new()
        .route("/health", get(|| async { r#"{"status":"Healthy"}"# }))
        .route("/v1/info", get(|| async { r#"{"release_id":"v1"}"# }))
        .route(
            "/v1/ping",
            post(|body: bytes::Bytes| async move { format!(r#"{{"ping_len":{}}}"#, body.len()) }),
        )
        .route(
            "/v1/operations",
            post(|body: bytes::Bytes| async move {
                if body.as_ref() == b"oversized" {
                    "x".repeat(4_096)
                } else {
                    format!(r#"{{"echo_len":{}}}"#, body.len())
                }
            }),
        );
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr: SocketAddr = app_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(app_listener, mock_app).await;
    });

    let proxy = AppProxyState::new(
        Arc::clone(&node.host_state),
        AppProxyConfig {
            upstream: AppUpstream::Tcp(app_addr),
            max_in_flight: 2,
            request_timeout: Duration::from_secs(5),
            max_request_bytes: 16_384,
            max_response_bytes: 1_024,
        },
    );
    let router = app_proxy::router(proxy);

    // Before provisioning, /health, /v1/info, /v1/ping, and /v1/operations ALL return 503.
    for (method, uri) in [
        ("GET", "/health"),
        ("GET", "/v1/info"),
        ("POST", "/v1/ping"),
        ("POST", "/v1/operations"),
    ] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {uri} must return 503 before provisioning"
        );
    }

    let (privs, pubs) = sample_operators();
    let (quorum_pub, shares) = split_new_quorum_seed(&pubs, 2).unwrap();
    let pivot = b"pivot-app-proxy-test".to_vec();
    let manifest = sample_manifest(&pivot, &quorum_pub, 1, "proxy-v1", pubs);
    let envelope = assemble_manifest(
        manifest.clone(),
        vec![
            sign_manifest_approval(&manifest, &privs[0]).unwrap(),
            sign_manifest_approval(&manifest, &privs[1]).unwrap(),
        ],
    )
    .unwrap();
    let boot = node
        .host_state
        .send_control(ProtocolMsg::BootStandardRequest {
            manifest_envelope: Box::new(envelope.clone()),
            pivot,
        })
        .await
        .unwrap();
    let doc = match boot {
        ProtocolMsg::BootStandardResponse {
            nsm_response: NsmResponse::Attestation { document },
            ..
        } => document,
        other => panic!("unexpected: {other:?}"),
    };
    for idx in [0usize, 1usize] {
        let (share, approval) = prepare_encrypted_share(
            &doc,
            &envelope,
            MOCK_ROOT_CERT_DER,
            &privs[idx],
            &shares[idx],
        )
        .unwrap();
        node.host_state
            .send_control(ProtocolMsg::ProvisionRequest { share, approval })
            .await
            .unwrap();
    }
    node.host_state
        .fetch_and_cache_live_boot_proof()
        .await
        .unwrap();

    // Now /health returns 200 OK.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // POST /v1/ping forwards cleanly.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ping")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"ping":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let ping_body = axum::body::to_bytes(res.into_body(), 4_096).await.unwrap();
    assert_eq!(ping_body.as_ref(), br#"{"ping_len":10}"#);

    // POST /v1/operations forwards cleanly.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/operations")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"ok":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 4_096).await.unwrap();
    assert_eq!(body.as_ref(), br#"{"echo_len":11}"#);

    // POST /v1/ping > 4 KiB is rejected at the route body limit (413) even when
    // max_request_bytes is 16 KiB.
    let res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ping")
                .body(Body::from(vec![b'a'; 4_097]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Oversized upstream response (> max_response_bytes) is rejected with 502.
    let res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/operations")
                .body(Body::from("oversized"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn security_hardening_peer_identity_pinning_single_flight_and_redaction() {
    // QOS-10: Debug formatting redacts private seeds and Shamir shares.
    let (privs, pubs) = sample_operators();
    let (quorum_pub, shares) = split_new_quorum_seed(&pubs, 2).unwrap();
    let priv_dbg = format!("{:?}", privs[0]);
    assert!(priv_dbg.contains("<redacted>"));
    assert!(!priv_dbg.contains(privs[0].seed_hex.as_str()));
    let share_dbg = format!("{:?}", shares[0]);
    assert!(share_dbg.contains("<redacted>"));
    assert!(!share_dbg.contains(shares[0].share_hex.as_str()));

    // Spin up a counting mock peer to verify QOS-03 single-flight deduplication
    // and QOS-04 fleet identity pinning.
    let peer_hits = Arc::new(AtomicUsize::new(0));
    let peer_hits_clone = Arc::clone(&peer_hits);
    let slow_peer = Router::new().route(
        "/internal/boot-proof/{key}",
        get(move || {
            let hits = Arc::clone(&peer_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                StatusCode::NOT_FOUND
            }
        }),
    );
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_peer_url = format!("http://{}", peer_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(peer_listener, slow_peer).await;
    });

    let pcr3 = nitro_pcr3_for_iam_role(IAM_ROLE_ARN);
    let peers_dir = TempDir::new().unwrap();
    let peers_file = peers_dir.path().join("peers.txt");
    std::fs::write(&peers_file, format!("{slow_peer_url}\n")).unwrap();
    let node = spawn_reaper_node_with_peers(PCR0, PCR1, PCR2, pcr3, Some(peers_file)).await;

    let http = reqwest::Client::new();

    // QOS-09: :3001 middleware rejects unauthenticated requests before path validation.
    let unauth_bad_hex = http
        .get(format!(
            "{}/internal/boot-proof/not-hex",
            node.boot_proof_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_bad_hex.status(), StatusCode::UNAUTHORIZED);

    // Provision node with fleet A.
    let pivot = b"fleet-a-pivot".to_vec();
    let manifest = sample_manifest(&pivot, &quorum_pub, 1, "rel-a", pubs.clone());
    let envelope = assemble_manifest(
        manifest.clone(),
        vec![
            sign_manifest_approval(&manifest, &privs[0]).unwrap(),
            sign_manifest_approval(&manifest, &privs[1]).unwrap(),
        ],
    )
    .unwrap();

    // QOS-11: Rejected control message does not reflect raw internal error string.
    let mut bad_manifest = manifest.clone();
    bad_manifest.pivot.debug_mode = true;
    let bad_env = qos_core::protocol::services::boot::manifest::VersionedManifestEnvelope::V2(
        qos_core::protocol::services::boot::manifest::v2::ManifestEnvelopeV2 {
            manifest: bad_manifest,
            manifest_set_approvals: vec![],
            share_set_approvals: vec![],
        },
    );
    let bad_ctrl = http
        .post(format!("{}/control/message", node.control_url))
        .header(header::AUTHORIZATION, CONTROL_AUTH)
        .json(&ProtocolMsg::BootStandardRequest {
            manifest_envelope: Box::new(bad_env),
            pivot: pivot.clone(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ctrl.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        bad_ctrl.text().await.unwrap(),
        "enclave control request failed"
    );

    // Boot and provision node cleanly.
    let boot = node
        .host_state
        .send_control(ProtocolMsg::BootStandardRequest {
            manifest_envelope: Box::new(envelope.clone()),
            pivot,
        })
        .await
        .unwrap();
    let doc = match boot {
        ProtocolMsg::BootStandardResponse {
            nsm_response: NsmResponse::Attestation { document },
            ..
        } => document,
        other => panic!("unexpected: {other:?}"),
    };
    for idx in [0usize, 1usize] {
        let (share, approval) = prepare_encrypted_share(
            &doc,
            &envelope,
            MOCK_ROOT_CERT_DER,
            &privs[idx],
            &shares[idx],
        )
        .unwrap();
        node.host_state
            .send_control(ProtocolMsg::ProvisionRequest { share, approval })
            .await
            .unwrap();
    }
    let bp = node
        .host_state
        .fetch_and_cache_live_boot_proof()
        .await
        .unwrap();

    // QOS-04: verify_wire_boot_proof accepts matching FleetIdentity and rejects mismatches.
    let valid_identity = FleetIdentity::from_envelope(&envelope).unwrap();
    assert!(
        verify_wire_boot_proof(
            &bp,
            &bp.ephemeral_public_key_hex,
            MOCK_ROOT_CERT_DER,
            Some(&valid_identity),
        )
        .is_ok()
    );
    let mut wrong_ns = valid_identity.clone();
    wrong_ns.namespace = "attacker-fleet".to_owned();
    assert!(
        verify_wire_boot_proof(
            &bp,
            &bp.ephemeral_public_key_hex,
            MOCK_ROOT_CERT_DER,
            Some(&wrong_ns),
        )
        .is_err()
    );
    let mut wrong_pcr3 = valid_identity.clone();
    wrong_pcr3.pcr3[0] ^= 0xff;
    assert!(
        verify_wire_boot_proof(
            &bp,
            &bp.ephemeral_public_key_hex,
            MOCK_ROOT_CERT_DER,
            Some(&wrong_pcr3),
        )
        .is_err()
    );
    let mut wrong_quorum = valid_identity;
    wrong_quorum.quorum_key[0] ^= 0xff;
    assert!(
        verify_wire_boot_proof(
            &bp,
            &bp.ephemeral_public_key_hex,
            MOCK_ROOT_CERT_DER,
            Some(&wrong_quorum),
        )
        .is_err()
    );

    // QOS-03: 8 concurrent cache misses for the same unknown key fan out ONLY ONCE.
    let miss_key = "ab".repeat(130);
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let client = http.clone();
        let url = format!("{}/internal/boot-proof/{miss_key}", node.boot_proof_url);
        join_set.spawn(async move {
            client
                .get(url)
                .header(header::AUTHORIZATION, BOOT_PROOF_AUTH)
                .send()
                .await
                .unwrap()
                .status()
        });
    }
    while let Some(res) = join_set.join_next().await {
        assert_eq!(res.unwrap(), StatusCode::NOT_FOUND);
    }
    assert_eq!(
        peer_hits.load(Ordering::SeqCst),
        1,
        "concurrent misses for the same key must deduplicate to a single peer request"
    );
}
