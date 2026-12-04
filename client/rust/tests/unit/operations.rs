//! Operations client tests covering INV-10 (an invalid grant is refused before any request),
//! INV-18 (the first reply's Boot Proof is checked), INV-20 (an unpinned network and an invalid
//! trust are refused at connect without any request), INV-23 (a reply without a decodable Boot
//! Proof is refused), and INV-28 (HTTPS origin and API key enforcement).

use std::cell::RefCell;
use std::rc::Rc;

use spr_decryption_wire::constants::{API_VERSION, TVC_APP_PROOF_SCHEME};
use spr_decryption_wire::encoding::jcs_serialize;
use spr_decryption_wire::error::ErrorCode;
use spr_decryption_wire::protocol::MAX_VIEW_GRANT_MS;

use super::*;
use crate::attestation::now_ms;
use crate::client::exchange::parse_operation_answer;
use crate::client::tests::{ReplyMutation, StubServer};

/// Records each POST and answers none.
struct Gate(Rc<RefCell<Vec<String>>>);

impl Transport for Gate {
    fn post(&self, url: &str, _: &str, _: usize) -> Result<Vec<u8>, ClientError> {
        panic!("a client posts its API key, got a bare POST to {url}");
    }

    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        _: &str,
        _: usize,
    ) -> Result<Vec<u8>, ClientError> {
        assert_eq!(api_key, "test-key");
        self.0.borrow_mut().push(format!("POST {url}"));
        Err(ClientError::Transport)
    }
}

fn gate() -> (Gate, Rc<RefCell<Vec<String>>>) {
    let urls = Rc::new(RefCell::new(Vec::new()));
    (Gate(Rc::clone(&urls)), urls)
}

/// A well-formed operation answer carrying `boot_proof`.
fn answer(boot_proof: serde_json::Value) -> Vec<u8> {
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
        "bootProof": boot_proof,
    });
    jcs_serialize(&body).unwrap().into_bytes()
}

fn devnet() -> NetworkTrust {
    pinned_trust(Network::Devnet).unwrap()
}

fn code<T>(result: Result<T, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Protocol(error)) => error.code,
        Err(other) => panic!("protocol error, got {other}"),
        Ok(_) => panic!("expected a protocol error"),
    }
}

#[test]
fn rejects_an_endpoint_that_is_not_an_https_origin_and_an_unusable_api_key() {
    for (endpoint, api_key) in [
        ("http://gate.example", "test-key"),
        ("https://gate.example/extra", "test-key"),
        ("https://gate.example?a=1", "test-key"),
        ("https://gate.example#frag", "test-key"),
        ("https://user:pass@gate.example", "test-key"),
        ("https://gate.example", " "),
        ("https://gate.example", "key\r\nx-injected: yes"),
    ] {
        let (transport, urls) = gate();
        let result = OperationsClient::connect_with_trust(devnet(), endpoint, api_key, transport);
        assert!(
            matches!(result, Err(ClientError::InvalidServiceConfig)),
            "{endpoint} {api_key:?}"
        );
        assert!(urls.borrow().is_empty());
    }
}

#[test]
fn connect_takes_the_compiled_in_trust_and_refuses_a_network_without_one() {
    let (transport, urls) = gate();
    let client = OperationsClient::connect(
        Network::Devnet,
        "https://gate.example",
        "test-key",
        transport,
    )
    .expect("devnet is pinned");
    assert_eq!(client.session.trust(), &devnet());

    // `wire/trust/mainnet.json` is `null` until mainnet is pinned.
    let (transport, mainnet_urls) = gate();
    assert_eq!(
        code(OperationsClient::connect(
            Network::Mainnet,
            "https://gate.example",
            "test-key",
            transport
        )),
        ErrorCode::TrustNotPinned
    );

    let (transport, invalid_urls) = gate();
    let mut single_operator = devnet();
    single_operator.network = Network::Mainnet;
    single_operator.manifest_set.threshold = 1;
    assert_eq!(
        code(OperationsClient::connect_with_trust(
            single_operator,
            "https://gate.example",
            "test-key",
            transport
        )),
        ErrorCode::TrustInvalid
    );
    for urls in [urls, mainnet_urls, invalid_urls] {
        assert!(urls.borrow().is_empty());
    }
}

/// The public client against a replica whose every reply carries a full Boot Proof, under the
/// system clock.
#[test]
fn the_first_operation_checks_the_boot_proof() {
    let connect = || {
        let server = StubServer::new(ReplyMutation::None);
        let trust = server.trust.clone();
        OperationsClient::connect_with_trust(trust, "https://gate.example", "test-key", server)
            .expect("connecting sends nothing")
    };
    let mut client = connect();
    client.session.root_der = qos_nsm::mock::MOCK_ROOT_CERT_DER.to_vec();
    assert!(client.transport.posts.borrow().is_empty());
    assert_eq!(
        client.address(&[7u8; 32]).unwrap().nullifier_pubkey,
        [4u8; 32]
    );
    assert_eq!(
        *client.transport.posts.borrow(),
        [(
            "https://gate.example/v1/decryption/operations".to_owned(),
            Some("test-key".to_owned())
        )]
    );

    // The same replica under the AWS root every connected client trusts.
    let client = connect();
    assert_eq!(
        code(client.address(&[7u8; 32])),
        ErrorCode::BootProofUnverified
    );
    assert_eq!(client.transport.posts.borrow().len(), 1);
}

#[test]
fn keys_for_refuses_an_invalid_grant_before_any_request() {
    struct Grantee;
    impl OwnerSigner for Grantee {
        fn pubkey(&self) -> [u8; 32] {
            [2; 32]
        }
        fn sign_offchain(&self, _: &[u8]) -> Result<[u8; 64], ClientError> {
            panic!("keys_for prompts no signature");
        }
    }

    let (transport, urls) = gate();
    let trust = devnet();
    let client = OperationsClient::connect_with_trust(
        trust.clone(),
        "https://gate.example",
        "test-key",
        transport,
    )
    .unwrap();
    let opened_ms = now_ms() - 60_000;
    let valid = ViewGrant {
        owner: bs58::encode([1u8; 32]).into_string(),
        grantee: bs58::encode(Grantee.pubkey()).into_string(),
        network: Network::Devnet,
        quorum_key_id: trust.quorum_key_id,
        quorum_key_epoch: trust.quorum_key_epoch,
        not_before_ms: opened_ms,
        expiry_ms: opened_ms + MAX_VIEW_GRANT_MS,
        signature: [0; 64],
    };

    type Edit = fn(&mut ViewGrant);
    let cases: [(&str, ErrorCode, Edit); 8] = [
        (
            "the grantee as owner",
            ErrorCode::InvalidSignature,
            |grant| grant.owner = grant.grantee.clone(),
        ),
        (
            "an owner that is not base58",
            ErrorCode::InvalidSignature,
            |grant| grant.owner = "0OIl".into(),
        ),
        (
            "an owner of 33 bytes",
            ErrorCode::InvalidSignature,
            |grant| grant.owner = bs58::encode([1u8; 33]).into_string(),
        ),
        ("another network", ErrorCode::NetworkMismatch, |grant| {
            grant.network = Network::Mainnet
        }),
        (
            "another Quorum key",
            ErrorCode::ReplyBindingMismatch,
            |grant| grant.quorum_key_id.push('x'),
        ),
        (
            "another Quorum key epoch",
            ErrorCode::QuorumKeyEpochMismatch,
            |grant| grant.quorum_key_epoch += 1,
        ),
        (
            "a window that has closed",
            ErrorCode::ExpiredRequest,
            |grant| grant.expiry_ms = grant.not_before_ms + 1,
        ),
        (
            "a window over thirty minutes",
            ErrorCode::ExpiredRequest,
            |grant| grant.expiry_ms += 1,
        ),
    ];
    for (name, expected, edit) in cases {
        let mut grant = valid.clone();
        edit(&mut grant);
        assert_eq!(code(client.keys_for(&Grantee, &grant)), expected, "{name}");
        assert!(urls.borrow().is_empty(), "{name}");
    }

    // The unedited grant gets as far as asking the service for the owner's keys.
    assert!(client.keys_for(&Grantee, &valid).is_err());
    assert_eq!(
        urls.borrow().as_slice(),
        ["POST https://gate.example/v1/decryption/operations"]
    );
}

#[test]
fn a_reply_without_a_decodable_boot_proof_is_refused() {
    let whole = serde_json::json!({
        "awsAttestationDocB64": "bm8=",
        "ephemeralPublicKeyHex": "00".repeat(130),
        "qosManifestEnvelopeB64": "bm8=",
    });
    let (_, boot) = parse_operation_answer(&answer(whole.clone())).unwrap();
    assert_eq!(boot.attestation, b"no");

    type Edit = fn(&mut serde_json::Value);
    let cases: [(&str, Edit); 5] = [
        ("null", |boot| *boot = serde_json::Value::Null),
        ("an attestation that is not base64", |boot| {
            boot["awsAttestationDocB64"] = "*".into()
        }),
        ("a manifest envelope that is not base64", |boot| {
            boot["qosManifestEnvelopeB64"] = "*".into()
        }),
        ("a key of 129 bytes", |boot| {
            boot["ephemeralPublicKeyHex"] = "00".repeat(129).into()
        }),
        ("a key in uppercase hex", |boot| {
            boot["ephemeralPublicKeyHex"] = "AA".repeat(130).into()
        }),
    ];
    for (name, edit) in cases {
        let mut boot = whole.clone();
        edit(&mut boot);
        assert_eq!(
            code(parse_operation_answer(&answer(boot))),
            ErrorCode::BootProofUnverified,
            "{name}"
        );
    }

    let mut absent: serde_json::Value = serde_json::from_slice(&answer(whole.clone())).unwrap();
    absent.as_object_mut().unwrap().remove("bootProof");
    assert_eq!(
        code(parse_operation_answer(
            jcs_serialize(&absent).unwrap().as_bytes()
        )),
        ErrorCode::BootProofUnverified
    );
}

#[test]
fn a_boot_proof_with_an_unknown_or_missing_field_is_not_parsed() {
    let mut extra = serde_json::json!({
        "awsAttestationDocB64": "bm8=",
        "ephemeralPublicKeyHex": "00".repeat(130),
        "qosManifestEnvelopeB64": "bm8=",
    });
    parse_operation_answer(&answer(extra.clone())).unwrap();
    let mut partial = extra.clone();
    extra["unknown"] = serde_json::Value::Null;
    assert_eq!(
        code(parse_operation_answer(&answer(extra))),
        ErrorCode::UnknownJsonField
    );
    partial
        .as_object_mut()
        .unwrap()
        .remove("qosManifestEnvelopeB64");
    let mut numeric = partial.clone();
    numeric["qosManifestEnvelopeB64"] = 1.into();
    for malformed in [partial, numeric, "bm8=".into()] {
        assert_eq!(
            code(parse_operation_answer(&answer(malformed))),
            ErrorCode::InvalidCanonicalJson
        );
    }
}

#[cfg(feature = "operator")]
#[test]
fn probe_owner_is_valid_non_weak_ed25519_key() {
    let key =
        ed25519_dalek::VerifyingKey::from_bytes(&crate::operator::PROBE_OWNER_ED25519).unwrap();
    assert!(!key.is_weak());
}
