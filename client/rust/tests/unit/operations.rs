//! Operations client tests covering INV-18 (authenticated replica reply & Boot Proof verification),
//! INV-20 (fail-closed unpinned mainnet), and INV-28 (HTTPS origin enforcement).

use std::cell::RefCell;
use std::rc::Rc;

use base64::Engine;
use p256::ecdsa::SigningKey;
use qos_p256::encrypt::P256EncryptPair;
use serde::Serialize;
use spr_decryption_wire::constants::{
    API_VERSION, EXPECTED_TURNKEY_TRUST_ROOT_ID, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::sign_p256_message;
use spr_decryption_wire::decryption_service::parse_service_request;
use spr_decryption_wire::encoding::{encode_lower_hex, jcs_serialize, parse_strict_json};
use spr_decryption_wire::error::ErrorCode;
use spr_decryption_wire::release::{
    sign_release_policy, PinnedReleaseAuthorities, ReleaseAuthorityKey,
};
use spr_decryption_wire::types::{
    AppProof, EncryptedRequest, EncryptedResponse, ManifestSetMember, ManifestSetPolicy, Network,
    OperationKind, ReleaseAuthoritySignature, ReleasePolicy, SignedReleasePolicy,
};

use super::*;

struct Gate {
    encryption: P256EncryptPair,
    urls: Rc<RefCell<Vec<String>>>,
    signing_secret: [u8; 32],
    ephemeral: Vec<u8>,
}

impl Transport for Gate {
    fn get(&self, url: &str, _: usize) -> Result<Vec<u8>, ClientError> {
        self.urls.borrow_mut().push(format!("GET {url}"));
        Err(ClientError::Transport)
    }

    fn post(&self, url: &str, _: &str, _: usize) -> Result<Vec<u8>, ClientError> {
        self.urls.borrow_mut().push(format!("POST {url}"));
        Err(ClientError::Transport)
    }

    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        body: &str,
        _: usize,
    ) -> Result<Vec<u8>, ClientError> {
        assert_eq!(api_key, "test-key");
        self.urls.borrow_mut().push(format!("POST {url}"));
        let request: EncryptedRequest = parse_strict_json(body).unwrap();
        let inner = self.encryption.decrypt(&request.ciphertext).unwrap();
        let inner = std::str::from_utf8(&inner).unwrap();
        let service = parse_service_request(inner).unwrap();
        let proof_payload = "{}";
        let signature = sign_p256_message(&self.signing_secret, proof_payload.as_bytes()).unwrap();
        let answer = OperationWire {
            response: EncryptedResponse {
                version: API_VERSION,
                request_id: service.request_id,
                encrypted_result: vec![0],
                tvc_app_proof: AppProof {
                    scheme: TVC_APP_PROOF_SCHEME.into(),
                    public_key: self.ephemeral.clone(),
                    proof_payload: proof_payload.into(),
                    signature: signature.to_vec(),
                },
            },
            boot_proof: Wire {
                aws_attestation_doc_b64: &base64::engine::general_purpose::STANDARD.encode(b"no"),
                ephemeral_public_key_hex: &encode_lower_hex(&self.ephemeral),
            },
        };
        Ok(jcs_serialize(&answer).unwrap().into_bytes())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OperationWire<'a> {
    response: EncryptedResponse,
    boot_proof: Wire<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Wire<'a> {
    aws_attestation_doc_b64: &'a str,
    ephemeral_public_key_hex: &'a str,
}

fn test_manifest_set() -> ManifestSetPolicy {
    const GENERATOR: [u8; 65] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    ManifestSetPolicy {
        threshold: 1,
        members: vec![ManifestSetMember {
            alias: "fixture-operator".into(),
            public_key: [GENERATOR, GENERATOR].concat(),
        }],
    }
}

fn signed_policy(gate: &Gate) -> (SignedReleasePolicy, PinnedReleaseAuthorities) {
    let secret = [4u8; 32];
    let point = SigningKey::from_slice(&secret)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false);
    let policy = ReleasePolicy {
        version: API_VERSION,
        network: Network::Devnet,
        security_domain_id: [0; 32],
        namespace: "fixture-namespace".into(),
        manifest_set: test_manifest_set(),
        minimum_manifest_nonce: 0,
        allowed_qos_identity_pcrs: vec![pcrs()],
        quorum_key_id: "quorum".into(),
        quorum_key_epoch: 1,
        quorum_public_key: gate.ephemeral.clone(),
        allowed_operations: vec![
            OperationKind::ServicePublicKeys,
            OperationKind::ServiceDecrypt,
        ],
        max_encrypted_request_bytes: 1_000_000,
        max_encrypted_response_bytes: 1_000_000,
        turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID.into(),
        valid_from_ms: 0,
        expires_at_ms: u64::MAX,
        revocation_epoch: 0,
    };
    let signature = sign_release_policy(&policy, &secret).unwrap();
    let signed = SignedReleasePolicy {
        policy,
        authority_set_id: "authorities".into(),
        signatures: vec![ReleaseAuthoritySignature {
            key_id: "authority".into(),
            signature: signature.to_vec(),
        }],
    };
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: "authorities".into(),
        threshold: 1,
        keys: vec![ReleaseAuthorityKey {
            key_id: "authority".into(),
            public_key: point.as_bytes().to_vec(),
        }],
        minimum_revocation_epoch: 0,
    };
    (signed, authorities)
}

fn gate() -> (Gate, Rc<RefCell<Vec<String>>>) {
    let encryption = P256EncryptPair::generate();
    let signing_secret = [5u8; 32];
    let point = SigningKey::from_slice(&signing_secret)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false);
    let mut ephemeral = Vec::new();
    ephemeral.extend_from_slice(&encryption.public_key().to_bytes());
    ephemeral.extend_from_slice(point.as_bytes());
    let urls = Rc::new(RefCell::new(Vec::new()));
    (
        Gate {
            encryption,
            urls: Rc::clone(&urls),
            signing_secret,
            ephemeral,
        },
        urls,
    )
}

fn pcrs() -> spr_decryption_wire::IdentityPcrs {
    spr_decryption_wire::IdentityPcrs {
        pcr0: [1; 48],
        pcr1: [1; 48],
        pcr2: [1; 48],
        pcr3: [1; 48],
    }
}

#[test]
fn rejects_an_endpoint_that_is_not_an_https_origin() {
    for invalid in [
        "http://gate.example",
        "https://gate.example/extra",
        "https://gate.example?a=1",
        "https://gate.example#frag",
        "https://user:pass@gate.example",
    ] {
        let (transport, urls) = gate();
        let (release, authorities) = signed_policy(&transport);
        let Err(error) = OperationsClient::connect(
            Network::Devnet,
            OperationsConfig::new(invalid, "test-key"),
            release,
            authorities,
            transport,
        ) else {
            panic!("expected endpoint {invalid} to be refused");
        };
        assert!(
            matches!(error, ClientError::InvalidServiceConfig),
            "{invalid}: {error}"
        );
        assert!(urls.borrow().is_empty());
    }
}

#[test]
fn the_first_operation_checks_the_boot_proof() {
    let (transport, urls) = gate();
    let (release, authorities) = signed_policy(&transport);
    let owner = [7u8; 32];
    let client = OperationsClient::connect(
        Network::Devnet,
        OperationsConfig::new("https://gate.example", "test-key"),
        release,
        authorities,
        transport,
    )
    .expect("the pin is enough to connect");
    assert!(urls.borrow().is_empty());
    let Err(error) = client.address(&owner) else {
        panic!("expected the boot proof to fail");
    };
    assert!(matches!(
        error,
        ClientError::Protocol(ref protocol) if protocol.code == ErrorCode::BootProofUnverified
    ));
    assert_eq!(
        urls.borrow().as_slice(),
        ["POST https://gate.example/v1/decryption/operations"]
    );
}

#[test]
fn reactive_refresh_rechecks_boot_proof_on_manifest_mismatch_and_respects_cooldown() {
    use qos_core::protocol::services::boot::manifest::VersionedManifestEnvelope;
    use spr_decryption_wire::constants::SHA384_LEN;

    let manifest_bytes = include_bytes!(
        "../../../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json"
    );
    let versioned = VersionedManifestEnvelope::try_from_slice_compat(manifest_bytes).unwrap();
    let VersionedManifestEnvelope::V2(envelope) = &versioned else {
        panic!("fixture envelope is v2");
    };
    let manifest = &envelope.manifest;
    let pcr = |bytes: &[u8]| -> [u8; SHA384_LEN] { bytes.try_into().unwrap() };
    let new_pcrs = spr_decryption_wire::IdentityPcrs {
        pcr0: pcr(&manifest.enclave.pcr0),
        pcr1: pcr(&manifest.enclave.pcr1),
        pcr2: pcr(&manifest.enclave.pcr2),
        pcr3: pcr(&manifest.enclave.pcr3),
    };
    let old_pcrs = pcrs();

    struct ReactiveGate {
        inner: Gate,
        manifest_b64: String,
        cdn_body: RefCell<Option<Vec<u8>>>,
    }

    impl Transport for ReactiveGate {
        fn get(&self, url: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
            self.inner.urls.borrow_mut().push(format!("GET {url}"));
            let body = self
                .cdn_body
                .borrow()
                .clone()
                .ok_or(ClientError::Transport)?;
            if body.len() > max_bytes {
                return Err(ClientError::ResponseTooLarge);
            }
            Ok(body)
        }

        fn post(&self, url: &str, body: &str, max_bytes: usize) -> Result<Vec<u8>, ClientError> {
            self.inner.post(url, body, max_bytes)
        }

        fn post_with_api_key(
            &self,
            url: &str,
            api_key: &str,
            body: &str,
            _: usize,
        ) -> Result<Vec<u8>, ClientError> {
            assert_eq!(api_key, "test-key");
            self.inner.urls.borrow_mut().push(format!("POST {url}"));
            let request: EncryptedRequest = parse_strict_json(body).unwrap();
            let inner = self.inner.encryption.decrypt(&request.ciphertext).unwrap();
            let inner = std::str::from_utf8(&inner).unwrap();
            let service = parse_service_request(inner).unwrap();
            let proof_payload = "{}";
            let signature =
                sign_p256_message(&self.inner.signing_secret, proof_payload.as_bytes()).unwrap();
            let answer = serde_json::json!({
                "response": EncryptedResponse {
                    version: API_VERSION,
                    request_id: service.request_id,
                    encrypted_result: vec![0],
                    tvc_app_proof: AppProof {
                        scheme: TVC_APP_PROOF_SCHEME.into(),
                        public_key: self.inner.ephemeral.clone(),
                        proof_payload: proof_payload.into(),
                        signature: signature.to_vec(),
                    },
                },
                "bootProof": {
                    "awsAttestationDocB64": base64::engine::general_purpose::STANDARD.encode(b"no"),
                    "ephemeralPublicKeyHex": encode_lower_hex(&self.inner.ephemeral),
                    "qosManifestEnvelopeB64": self.manifest_b64,
                },
            });
            Ok(jcs_serialize(&answer).unwrap().into_bytes())
        }
    }

    let (base_gate, urls) = gate();
    let secret = [4u8; 32];
    let point = SigningKey::from_slice(&secret)
        .unwrap()
        .verifying_key()
        .to_sec1_point(false);
    let manifest_set = ManifestSetPolicy {
        threshold: manifest.manifest_set.threshold,
        members: manifest
            .manifest_set
            .members
            .iter()
            .map(|member| ManifestSetMember {
                alias: member.alias.clone(),
                public_key: member.pub_key.clone(),
            })
            .collect(),
    };
    let make_signed = |allowed: Vec<spr_decryption_wire::IdentityPcrs>,
                       quorum_public_key: Vec<u8>,
                       valid_from_ms: u64| {
        let policy = ReleasePolicy {
            version: API_VERSION,
            network: Network::Devnet,
            security_domain_id: [0; 32],
            namespace: manifest.namespace.name.clone(),
            manifest_set: manifest_set.clone(),
            minimum_manifest_nonce: 0,
            allowed_qos_identity_pcrs: allowed,
            quorum_key_id: "quorum".into(),
            quorum_key_epoch: 1,
            quorum_public_key,
            allowed_operations: vec![
                OperationKind::ServicePublicKeys,
                OperationKind::ServiceDecrypt,
            ],
            max_encrypted_request_bytes: 1_000_000,
            max_encrypted_response_bytes: 1_000_000,
            turnkey_trust_root_id: EXPECTED_TURNKEY_TRUST_ROOT_ID.into(),
            valid_from_ms,
            expires_at_ms: u64::MAX,
            revocation_epoch: 0,
        };
        let signature = sign_release_policy(&policy, &secret).unwrap();
        SignedReleasePolicy {
            policy,
            authority_set_id: "authorities".into(),
            signatures: vec![ReleaseAuthoritySignature {
                key_id: "authority".into(),
                signature: signature.to_vec(),
            }],
        }
    };
    let authorities = PinnedReleaseAuthorities {
        authority_set_id: "authorities".into(),
        threshold: 1,
        keys: vec![ReleaseAuthorityKey {
            key_id: "authority".into(),
            public_key: point.as_bytes().to_vec(),
        }],
        minimum_revocation_epoch: 0,
    };

    // Confirm that rotating from [old_pcrs] to [old_pcrs, new_pcrs] transitions the real
    // manifest envelope from BootProofUnverified("manifest") to passing the manifest check.
    let manifest_v1 = make_signed(vec![old_pcrs], manifest.namespace.quorum_key.clone(), 1_000);
    let manifest_v2 = make_signed(
        vec![old_pcrs, new_pcrs],
        manifest.namespace.quorum_key.clone(),
        2_000,
    );
    let proof_payload = "{}";
    let proof_sig = sign_p256_message(&base_gate.signing_secret, proof_payload.as_bytes()).unwrap();
    let app_proof = AppProof {
        scheme: TVC_APP_PROOF_SCHEME.into(),
        public_key: base_gate.ephemeral.clone(),
        proof_payload: proof_payload.into(),
        signature: proof_sig.to_vec(),
    };
    let real_manifest_boot = BootProof {
        attestation: b"not-cbor".to_vec(),
        ephemeral_public_key: base_gate.ephemeral.as_slice().try_into().unwrap(),
        manifest_envelope: manifest_bytes.to_vec(),
    };
    assert!(matches!(
        verify_reply_boot(&manifest_v1, &app_proof, &real_manifest_boot, 5_000),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("manifest"),
        }))
    ));
    assert!(matches!(
        verify_reply_boot(&manifest_v2, &app_proof, &real_manifest_boot, 5_000),
        Err(ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("decode"),
        }))
    ));

    let policy_v1 = make_signed(vec![old_pcrs], base_gate.ephemeral.clone(), 1_000);
    let policy_v2 = make_signed(vec![old_pcrs, new_pcrs], base_gate.ephemeral.clone(), 2_000);

    // Note: initial policy_v1 starts cached at fetch time, then CDN rotates to policy_v2 before
    // the operation reply arrives with the new_pcrs manifest envelope.
    let transport = ReactiveGate {
        inner: base_gate,
        manifest_b64: base64::engine::general_purpose::STANDARD.encode(manifest_bytes),
        cdn_body: RefCell::new(Some(jcs_serialize(&policy_v1).unwrap().into_bytes())),
    };
    let client = OperationsClient::connect_with_clock(
        Network::Devnet,
        OperationsConfig::new("https://gate.example", "test-key").with_dynamic_policy(
            DynamicPolicyConfig {
                policy_url: "https://cdn.example/decryption-policy/devnet.json".into(),
                cache_ttl_ms: Some(300_000),
                refresh_cooldown_ms: Some(10_000),
            },
        ),
        Some(policy_v1),
        authorities,
        transport,
        Some(|| 5_000),
    )
    .expect("dynamic client connects");

    // Pre-warm cache with policy_v1 (simulating cache hit within TTL), then rotate CDN to policy_v2.
    assert_eq!(
        client
            .session
            .current_policy(&client.transport)
            .unwrap()
            .allowed_qos_identity_pcrs,
        vec![old_pcrs]
    );
    *client.transport.cdn_body.borrow_mut() = Some(jcs_serialize(&policy_v2).unwrap().into_bytes());

    let owner = [7u8; 32];
    let Err(error) = client.address(&owner) else {
        panic!("expected synthetic attestation bytes to fail at decode after manifest check");
    };
    // Because manifest.namespace.quorum_key != gate.ephemeral, approved_manifest_digest fails at "manifest",
    // which triggers ONE reactive GET to the CDN and adopts policy_v2, then re-checks.
    assert!(matches!(
        error,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("manifest"),
        })
    ));
    assert_eq!(
        urls.borrow().as_slice(),
        [
            "GET https://cdn.example/decryption-policy/devnet.json",
            "POST https://gate.example/v1/decryption/operations",
            "GET https://cdn.example/decryption-policy/devnet.json",
        ]
    );
    assert_eq!(
        client
            .session
            .require_current()
            .unwrap()
            .policy
            .allowed_qos_identity_pcrs,
        vec![old_pcrs, new_pcrs]
    );

    // Second mismatch within cooldown does NOT hit the CDN again.
    let _ = client.address(&owner);
    assert_eq!(
        urls.borrow().as_slice(),
        [
            "GET https://cdn.example/decryption-policy/devnet.json",
            "POST https://gate.example/v1/decryption/operations",
            "GET https://cdn.example/decryption-policy/devnet.json",
            "POST https://gate.example/v1/decryption/operations",
        ]
    );
}

#[test]
fn rejects_unpinned_mainnet_before_connecting() {
    let (transport, urls) = gate();
    let (release, authorities) = signed_policy(&transport);
    let Err(error) = OperationsClient::connect(
        Network::Mainnet,
        OperationsConfig::new("https://gate.example", "test-key"),
        release,
        authorities,
        transport,
    ) else {
        panic!("expected unpinned mainnet to fail closed");
    };
    assert!(matches!(
        error,
        ClientError::Protocol(ref protocol) if protocol.code == ErrorCode::ReleaseNotPinned
    ));
    assert!(urls.borrow().is_empty());
}

#[test]
fn connect_dynamic_defaults_to_canonical_policy_cdn_url() {
    let (transport, urls) = gate();
    let (release, authorities) = signed_policy(&transport);
    let client = OperationsClient::connect_dynamic(
        Network::Devnet,
        OperationsConfig::new("https://gate.example", "test-key"),
        Some(release),
        authorities,
        transport,
    )
    .expect("dynamic client connects with canonical default CDN URL");
    let owner = [7u8; 32];
    let _ = client.address(&owner);
    // Initial policy fetch uses the canonical CDN URL, falls back to the unexpired bundled
    // policy on transport failure, and reactive refresh after the synthetic Boot Proof mismatch
    // also targets the canonical CDN URL.
    assert_eq!(
        urls.borrow().as_slice(),
        [
            format!("GET {}", spr_decryption_wire::DEFAULT_DEVNET_POLICY_URL),
            "POST https://gate.example/v1/decryption/operations".to_owned(),
            format!("GET {}", spr_decryption_wire::DEFAULT_DEVNET_POLICY_URL),
        ]
    );

    let configured = OperationsConfig::new("https://gate.example", "test-key")
        .with_dynamic_policy(DynamicPolicyConfig::for_network(Network::Mainnet));
    assert_eq!(
        configured.policy.as_ref().map(|p| p.policy_url.as_str()),
        Some(spr_decryption_wire::DEFAULT_MAINNET_POLICY_URL)
    );
}

#[test]
fn rejects_null_boot_proof_on_attested_client() {
    let (transport, _) = gate();
    let (release, authorities) = signed_policy(&transport);
    let client = OperationsClient::connect(
        Network::Devnet,
        OperationsConfig::new("https://gate.example", "test-key"),
        release,
        authorities,
        transport,
    )
    .expect("connect");

    let body = serde_json::json!({
        "response": {
            "version": API_VERSION,
            "request_id": "00".repeat(32),
            "encrypted_result": "00",
            "tvc_app_proof": {
                "scheme": TVC_APP_PROOF_SCHEME,
                "public_key": "00".repeat(130),
                "proof_payload": "{}",
                "signature": "00".repeat(64),
            },
        },
        "bootProof": null,
    });
    let err = client
        .open_http(jcs_serialize(&body).unwrap().as_bytes())
        .expect_err("null bootProof must fail closed on attested client");
    assert!(matches!(
        err,
        ClientError::Protocol(TvcError {
            code: ErrorCode::BootProofUnverified,
            detail: Some("decode"),
        })
    ));
}
