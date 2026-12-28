//! Decryption client tests covering INV-05 (a reply sealed to another key is refused), INV-07
//! (pre-signing batch splitting, request ceiling, and a plaintext count that matches each
//! batch), INV-09 (owner-signed half-open grant window <= 30m), INV-10 (local validation before
//! key fetch or signature prompt), INV-13 (ordered batch decryption and cached nullifier
//! secret), INV-18 (reply App Proof, Boot Proof, envelope, and plaintext verification), and INV-21
//! (the operator probe verifies a live endpoint and returns its manifest hash).
//!
//! Every stub reply carries a Boot Proof the session verifies in full, under the mock root.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use base64::Engine;

use ed25519_dalek::Signer;
use p256::ecdsa::SigningKey;
use qos_core::protocol::services::boot::manifest::ManifestV2;
use serde_json::{json, Value};
use spr_decryption_wire::constants::{
    API_VERSION, MAX_ENCRYPTED_RESPONSE_BYTES, QOS_P256_PUBLIC_LEN, TVC_APP_PROOF_SCHEME,
};
use spr_decryption_wire::crypto::{result_digest, sign_p256_message};
use spr_decryption_wire::encoding::{
    canonicalize_json_value, encode_lower_hex, jcs_serialize, parse_strict_json,
};
use spr_decryption_wire::error::ErrorCode;
use spr_decryption_wire::frame::{FrameDomain, FramePublicKey, FrameSecretKey};
use spr_decryption_wire::keys::{NullifierSecret, UserSeed, UtxoKey};
use spr_decryption_wire::protocol::{
    decode_ed25519_signature, export_message, parse_canonical_service_request,
    service_request_digest, view_grant_digest, view_grant_message, AppProof, DecryptItem,
    DecryptLabel, DecryptedOutputs, EncryptedRequest, EncryptedResponse, EncryptionKeys,
    KeyRecipient, Network, RecipientKeys, ServiceOperation, ServiceResult, ViewGrant,
    MAX_VIEW_GRANT_MS, SERVICE_PROOF_TYPE,
};

use super::exchange::{
    decrypt_items_with, export_user_seeds, fetch_encryption_keys, ExchangeClient,
};
use super::keys::{accept_grant, ServiceKeys, SignViewGrant, Utxo};
use crate::attestation::tests::{
    approved, manifest_under, mock_root_session, operator, replica_key, request_key, trust_pinning,
    Claims, ATTESTED_MS,
};
use crate::attestation::{aws_root_der, BootProof};
use crate::connection::{Session, Transport};
use crate::{ClientError, OwnerSigner};
use spr_decryption_wire::trust::NetworkTrust;

struct Key(ed25519_dalek::SigningKey);

impl Key {
    fn from_seed(seed: u8) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }
}

impl OwnerSigner for Key {
    fn pubkey(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; 64], ClientError> {
        Ok(self.0.sign(message).to_bytes())
    }
}

const SECRET: NullifierSecret = NullifierSecret {
    seed_version: 1,
    nullifier_secret: [9; 31],
};
const SEED: UserSeed = UserSeed {
    seed_version: 1,
    user_seed: [5; 32],
};

/// The stub sessions' clock.
const NOW_MS: u64 = ATTESTED_MS;

fn target() -> NetworkTrust {
    trust_pinning(&manifest_under(1, &[&operator(1)]))
}

fn grant_for(grantee: &Key, not_before_ms: u64, expiry_ms: u64) -> SignViewGrant {
    SignViewGrant {
        grantee: grantee.pubkey(),
        network: Network::Devnet,
        not_before_ms,
        expiry_ms,
    }
}

fn code(error: ClientError) -> ErrorCode {
    match error {
        ClientError::Protocol(error) => error.code,
        other => panic!("protocol error, got {other}"),
    }
}

#[test]
fn the_owner_signs_the_grant_and_the_grantee_carries_it() {
    let owner = Key::from_seed(1);
    let grantee = Key::from_seed(2);
    let grant = grant_for(&grantee, NOW_MS, NOW_MS + MAX_VIEW_GRANT_MS)
        .sign(&owner)
        .expect("grant");
    let digest = view_grant_digest(&grant).expect("digest");
    owner
        .0
        .verifying_key()
        .verify_strict(
            &view_grant_message(&owner.pubkey(), &digest),
            &ed25519_dalek::Signature::from_bytes(
                decode_ed25519_signature(&grant.signature).unwrap(),
            ),
        )
        .expect("owner signature");

    accept_grant(&grantee, &grant, &target(), NOW_MS).expect("grant");

    let other = Key::from_seed(3);
    assert_eq!(
        code(accept_grant(&other, &grant, &target(), NOW_MS).expect_err("grantee")),
        ErrorCode::InvalidSignature
    );
    assert_eq!(
        code(
            accept_grant(&grantee, &grant, &target(), NOW_MS + MAX_VIEW_GRANT_MS)
                .expect_err("expired")
        ),
        ErrorCode::ExpiredRequest
    );

    let mut other_network = grant.clone();
    other_network.network = Network::Mainnet;
    assert_eq!(
        code(accept_grant(&grantee, &other_network, &target(), NOW_MS).expect_err("network")),
        ErrorCode::NetworkMismatch
    );

    // Not yet valid (now < not_before_ms).
    assert_eq!(
        code(accept_grant(&grantee, &grant, &target(), NOW_MS - 1).expect_err("not yet valid")),
        ErrorCode::ExpiredRequest
    );
}

#[test]
fn a_grant_names_someone_else_for_at_most_thirty_minutes() {
    let owner = Key::from_seed(1);
    let grantee = Key::from_seed(2);
    assert_eq!(
        code(
            grant_for(&owner, 1_000, 1_000 + 1)
                .sign(&owner)
                .expect_err("self")
        ),
        ErrorCode::InvalidSignature
    );
    assert_eq!(
        code(
            grant_for(&grantee, 1_000, 1_000)
                .sign(&owner)
                .expect_err("zero span")
        ),
        ErrorCode::ExpiredRequest
    );
    assert_eq!(
        code(
            grant_for(&grantee, 1_000, 999)
                .sign(&owner)
                .expect_err("inverted span")
        ),
        ErrorCode::ExpiredRequest
    );
    assert_eq!(
        code(
            grant_for(&grantee, 1_000, 1_000 + MAX_VIEW_GRANT_MS + 1)
                .sign(&owner)
                .expect_err("span")
        ),
        ErrorCode::ExpiredRequest
    );
}

const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

fn high_s_signature(low_s: &[u8; 64]) -> Vec<u8> {
    let mut high = [0u8; 32];
    let mut borrow = 0u16;
    for i in (0..32).rev() {
        let n = u16::from(P256_N[i]);
        let s = u16::from(low_s[32 + i]);
        high[i] = n.wrapping_sub(s).wrapping_sub(borrow) as u8;
        borrow = u16::from(n < s + borrow);
    }
    let mut out = low_s.to_vec();
    out[32..].copy_from_slice(&high);
    out
}

#[derive(Clone, Copy)]
pub(super) enum ReplyMutation {
    None,
    ProofType,
    ProofRemovedVersion,
    ProofRemovedRequestId,
    ProofRequestDigest,
    ProofResultDigest,
    ProofOperation,
    ProofExtraField,
    ProofNoTimestamp,
    ProofNumericTimestamp,
    ProofNonCanonicalPayload,
    ProofWrongScheme,
    ProofBadSignature,
    ProofHighSSignature,
    ResponseOversizedEncryptedResult,
    ResponseTamperedCiphertext,
    EnvelopeWrongReceiver,
    PlaintextNonCanonicalJson,
    PlaintextWrongResultVariant,
    PlaintextMissingKey,
    PlaintextExtraKey,
}

/// The owner, signature and request digest of one `Export`.
type SignedExport = (String, Vec<u8>, [u8; 32]);

pub(super) struct StubServer {
    pub(super) trust: NetworkTrust,
    manifest: ManifestV2,
    replica_signing_secret: [u8; 32],
    replica_public: [u8; QOS_P256_PUBLIC_LEN],
    mutation: ReplyMutation,
    /// The URL and API key of each POST, `None` for one sent without a key.
    pub(super) posts: RefCell<Vec<(String, Option<String>)>>,
    batch_sizes: RefCell<Vec<usize>>,
    exports: RefCell<Vec<SignedExport>>,
    /// How many plaintexts each successive `Decrypt` reply adds to or drops from its batch.
    plaintext_deltas: RefCell<VecDeque<isize>>,
    /// The Boot Proof served with each reply.
    boot: BootProof,
}

impl StubServer {
    /// A replica whose manifest one operator approved, and the trust that pins it.
    pub(super) fn new(mutation: ReplyMutation) -> Self {
        let quorum_sign = SigningKey::from_slice(&[7u8; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false);
        let quorum_public = [quorum_sign.as_bytes(), quorum_sign.as_bytes()].concat();

        let replica_signing_secret = [8u8; 32];
        let replica_public = replica_key(&replica_signing_secret);

        let approver = operator(1);
        let mut manifest = manifest_under(1, &[&approver]);
        manifest.namespace.quorum_key = quorum_public;
        let boot = BootProof {
            attestation: Claims::of(&manifest, &replica_public).attest(),
            ephemeral_public_key: replica_public,
            manifest_envelope: approved(&manifest, &[&approver]),
        };

        Self {
            trust: trust_pinning(&manifest),
            manifest,
            replica_signing_secret,
            replica_public,
            mutation,
            posts: RefCell::new(Vec::new()),
            batch_sizes: RefCell::new(Vec::new()),
            exports: RefCell::new(Vec::new()),
            plaintext_deltas: RefCell::new(VecDeque::new()),
            boot,
        }
    }

    fn session(&self) -> Session {
        mock_root_session(self.trust.clone(), || NOW_MS)
    }

    fn client<'a>(&'a self, session: &'a Session) -> ExchangeClient<'a> {
        ExchangeClient {
            session,
            transport: self,
            api_key: Some("test-key"),
        }
    }

    fn posts(&self) -> usize {
        self.posts.borrow().len()
    }

    fn sign_proof(&self, payload_json: &str) -> AppProof {
        // The replica signs the bytes it sends, so only the canonical-form check can reject them.
        let proof_payload = match self.mutation {
            ReplyMutation::ProofNonCanonicalPayload => format!(" {payload_json}"),
            _ => payload_json.to_owned(),
        };
        let sig =
            sign_p256_message(&self.replica_signing_secret, proof_payload.as_bytes()).unwrap();
        let signature = match self.mutation {
            ReplyMutation::ProofBadSignature | ReplyMutation::ResponseOversizedEncryptedResult => {
                vec![0u8; 64]
            }
            ReplyMutation::ProofHighSSignature => high_s_signature(&sig),
            _ => sig.to_vec(),
        };
        let scheme = match self.mutation {
            ReplyMutation::ProofWrongScheme => "SIGNATURE_SCHEME_TK_API_P256".into(),
            _ => TVC_APP_PROOF_SCHEME.into(),
        };
        AppProof {
            scheme,
            public_key: self.replica_public.to_vec(),
            proof_payload,
            signature,
        }
    }

    fn reply(&self, body: &str) -> Vec<u8> {
        let wire: EncryptedRequest = parse_strict_json(body).unwrap();
        let plain = request_key()
            .open(FrameDomain::Request, &wire.ciphertext)
            .unwrap();
        let req = parse_canonical_service_request(std::str::from_utf8(&plain).unwrap())
            .unwrap()
            .0;
        let req_digest = service_request_digest(&req).unwrap();

        let result_struct = match (&req.operation, self.mutation) {
            (
                ServiceOperation::EncryptionKeys { .. } | ServiceOperation::Export { .. },
                ReplyMutation::PlaintextWrongResultVariant,
            ) => ServiceResult::Decrypt(DecryptedOutputs {
                plaintexts: Vec::new(),
                nullifier_secrets: vec![SECRET],
            }),
            (ServiceOperation::EncryptionKeys { recipients }, mutation) => {
                let count = match mutation {
                    ReplyMutation::PlaintextMissingKey => recipients.len() - 1,
                    ReplyMutation::PlaintextExtraKey => recipients.len() + 1,
                    _ => recipients.len(),
                };
                ServiceResult::EncryptionKeys(EncryptionKeys {
                    salt: [3; 16],
                    keys: (0..count)
                        .map(|index| RecipientKeys {
                            utxo_key: UtxoKey::from_bytes(&[index as u8; 32]),
                            nullifier_public_key: [4; 32],
                        })
                        .collect(),
                })
            }
            (ServiceOperation::Export { owner, signature }, _) => {
                self.exports
                    .borrow_mut()
                    .push((owner.clone(), signature.clone(), req_digest));
                ServiceResult::Export {
                    user_seeds: vec![SEED],
                }
            }
            (ServiceOperation::Decrypt { items, .. }, _) => {
                self.batch_sizes.borrow_mut().push(items.len());
                let mut plaintexts: Vec<Vec<u8>> =
                    items.iter().map(|i| i.ciphertext.clone()).collect();
                let delta = self.plaintext_deltas.borrow_mut().pop_front().unwrap_or(0);
                plaintexts.truncate(plaintexts.len().saturating_add_signed(delta.min(0)));
                plaintexts.extend((0..delta).map(|_| vec![0xee]));
                ServiceResult::Decrypt(DecryptedOutputs {
                    plaintexts,
                    nullifier_secrets: vec![SECRET],
                })
            }
        };

        let mut plaintext = jcs_serialize(&result_struct).unwrap();
        if matches!(self.mutation, ReplyMutation::PlaintextNonCanonicalJson) {
            plaintext = format!(" {plaintext}");
        }

        let receiver_key = match self.mutation {
            ReplyMutation::EnvelopeWrongReceiver => FrameSecretKey::generate().public_key(),
            _ => FramePublicKey::from_bytes(&req.client_response_public_key).unwrap(),
        };
        let mut encrypted_result = receiver_key
            .seal(FrameDomain::Response, plaintext.as_bytes())
            .unwrap();
        let signed_result_digest = result_digest(&encrypted_result);

        let mut payload: Value = json!({
            "type": SERVICE_PROOF_TYPE,
            "request_digest": encode_lower_hex(&req_digest),
            "result_digest": encode_lower_hex(&signed_result_digest),
            "operation": req.operation.kind().as_str(),
            "timestampMs": ATTESTED_MS.to_string(),
        });
        match self.mutation {
            ReplyMutation::ProofType => payload["type"] = json!("wrong"),
            ReplyMutation::ProofRemovedVersion => payload["version"] = json!(API_VERSION),
            ReplyMutation::ProofRemovedRequestId => payload["request_id"] = json!("00".repeat(32)),
            ReplyMutation::ProofRequestDigest => payload["request_digest"] = json!("00".repeat(32)),
            ReplyMutation::ProofResultDigest => payload["result_digest"] = json!("00".repeat(32)),
            ReplyMutation::ProofOperation => payload["operation"] = json!("ServiceDecrypt"),
            ReplyMutation::ProofExtraField => {
                payload["sealed_seed_digest"] = json!("00".repeat(32));
            }
            ReplyMutation::ProofNoTimestamp => {
                payload.as_object_mut().unwrap().remove("timestampMs");
            }
            ReplyMutation::ProofNumericTimestamp => payload["timestampMs"] = json!(ATTESTED_MS),
            _ => {}
        }
        let proof_payload = canonicalize_json_value(&payload).unwrap();
        let proof = self.sign_proof(&proof_payload);

        match self.mutation {
            ReplyMutation::ResponseOversizedEncryptedResult => {
                encrypted_result = vec![0u8; MAX_ENCRYPTED_RESPONSE_BYTES as usize + 1];
            }
            ReplyMutation::ResponseTamperedCiphertext => encrypted_result.push(0),
            _ => {}
        }

        let response = EncryptedResponse {
            encrypted_result,
            tvc_app_proof: proof,
        };
        let response_json = jcs_serialize(&response).unwrap();
        let boot = &self.boot;
        let base64 = base64::engine::general_purpose::STANDARD;
        format!(
            r#"{{"response":{response_json},"bootProof":{{"awsAttestationDocB64":"{}","ephemeralPublicKeyHex":"{}","qosManifestEnvelopeB64":"{}"}}}}"#,
            base64.encode(&boot.attestation),
            encode_lower_hex(&boot.ephemeral_public_key),
            base64.encode(&boot.manifest_envelope),
        )
        .into_bytes()
    }
}

impl Transport for StubServer {
    fn post_with_api_key(
        &self,
        url: &str,
        api_key: &str,
        body: &str,
        _: usize,
    ) -> Result<Vec<u8>, ClientError> {
        let post = (url.to_owned(), Some(api_key.to_owned()));
        self.posts.borrow_mut().push(post);
        Ok(self.reply(body))
    }

    fn post(&self, url: &str, body: &str, _: usize) -> Result<Vec<u8>, ClientError> {
        self.posts.borrow_mut().push((url.to_owned(), None));
        Ok(self.reply(body))
    }
}

#[test]
fn exchange_verifies_reply_proof_envelope_and_rejects_field_tampering() {
    // Positive control: an untouched reply opens and yields the keys.
    let ok_server = StubServer::new(ReplyMutation::None);
    let ok_session = ok_server.session();
    let (issued, _) =
        fetch_encryption_keys(ok_server.client(&ok_session), &recipients()).expect("valid reply");
    assert_eq!(issued.salt, [3; 16]);
    assert_eq!(issued.keys.len(), 2);
    assert_eq!(issued.keys[1].utxo_key, UtxoKey::from_bytes(&[1; 32]));
    assert_eq!(issued.keys[1].nullifier_public_key, [4; 32]);

    let protocol_cases = [
        (ReplyMutation::ProofType, ErrorCode::ReplyBindingMismatch),
        (
            ReplyMutation::ProofRemovedVersion,
            ErrorCode::UnknownJsonField,
        ),
        (
            ReplyMutation::ProofRemovedRequestId,
            ErrorCode::UnknownJsonField,
        ),
        (
            ReplyMutation::ProofRequestDigest,
            ErrorCode::ReplyBindingMismatch,
        ),
        (
            ReplyMutation::ProofResultDigest,
            ErrorCode::ReplyBindingMismatch,
        ),
        (
            ReplyMutation::ProofOperation,
            ErrorCode::ReplyBindingMismatch,
        ),
        (ReplyMutation::ProofExtraField, ErrorCode::UnknownJsonField),
        (
            ReplyMutation::ProofNoTimestamp,
            ErrorCode::TurnkeyEvidenceInvalid,
        ),
        (
            ReplyMutation::ProofNumericTimestamp,
            ErrorCode::TurnkeyEvidenceInvalid,
        ),
        (
            ReplyMutation::ProofNonCanonicalPayload,
            ErrorCode::TurnkeyEvidenceInvalid,
        ),
        (
            ReplyMutation::ProofWrongScheme,
            ErrorCode::TurnkeyEvidenceInvalid,
        ),
        (
            ReplyMutation::ProofBadSignature,
            ErrorCode::InvalidSignature,
        ),
        (
            ReplyMutation::ProofHighSSignature,
            ErrorCode::HighSSignature,
        ),
        (
            ReplyMutation::ResponseTamperedCiphertext,
            ErrorCode::ReplyBindingMismatch,
        ),
        (
            ReplyMutation::PlaintextNonCanonicalJson,
            ErrorCode::InvalidCanonicalJson,
        ),
        (
            ReplyMutation::PlaintextWrongResultVariant,
            ErrorCode::ReplyBindingMismatch,
        ),
        (
            ReplyMutation::PlaintextMissingKey,
            ErrorCode::ReplyBindingMismatch,
        ),
        (
            ReplyMutation::PlaintextExtraKey,
            ErrorCode::ReplyBindingMismatch,
        ),
    ];
    for (mutation, expected) in protocol_cases {
        let server = StubServer::new(mutation);
        let session = server.session();
        let err = fetch_encryption_keys(server.client(&session), &recipients())
            .expect_err("tampered reply must fail");
        assert_eq!(code(err), expected);
    }

    // An oversized encrypted_result carries a bad App Proof signature too, proving it is
    // rejected before signature and Boot Proof verification.
    let oversized = StubServer::new(ReplyMutation::ResponseOversizedEncryptedResult);
    let oversized_session = oversized.session();
    assert!(matches!(
        fetch_encryption_keys(oversized.client(&oversized_session), &recipients()),
        Err(ClientError::ResponseTooLarge)
    ));

    // Ciphertext encrypted to another receiver key fails envelope decryption.
    let wrong_receiver = StubServer::new(ReplyMutation::EnvelopeWrongReceiver);
    let wrong_receiver_session = wrong_receiver.session();
    assert!(matches!(
        fetch_encryption_keys(
            wrong_receiver.client(&wrong_receiver_session),
            &recipients()
        ),
        Err(ClientError::InvalidEnvelope)
    ));
}

fn recipients() -> [KeyRecipient; 2] {
    [1, 2].map(|tag| KeyRecipient {
        address: bs58::encode(Key::from_seed(11).pubkey()).into_string(),
        tag: [tag; 32],
    })
}

/// A client whose pin names another request key cannot reach the service: the request does not
/// open there, and nothing falls back to another key.
#[test]
fn a_request_opens_only_with_the_pinned_request_key() {
    struct Capture(RefCell<Vec<u8>>);
    impl Transport for Capture {
        fn post(&self, _: &str, body: &str, _: usize) -> Result<Vec<u8>, ClientError> {
            let request: EncryptedRequest = parse_strict_json(body).unwrap();
            *self.0.borrow_mut() = request.ciphertext;
            Err(ClientError::Transport)
        }
        fn post_with_api_key(
            &self,
            url: &str,
            _: &str,
            body: &str,
            max_bytes: usize,
        ) -> Result<Vec<u8>, ClientError> {
            self.post(url, body, max_bytes)
        }
    }

    let other_key = FrameSecretKey::generate();
    let mut trust = target();
    trust.request_public_key = other_key.public_key().to_bytes();
    let session = mock_root_session(trust, || NOW_MS);
    let transport = Capture(RefCell::default());
    let client = ExchangeClient {
        session: &session,
        transport: &transport,
        api_key: None,
    };
    assert!(fetch_encryption_keys(client, &recipients()).is_err());
    let frame = transport.0.borrow();
    assert!(request_key().open(FrameDomain::Request, &frame).is_none());
    assert!(other_key.open(FrameDomain::Request, &frame).is_some());
}

#[test]
fn an_export_is_signed_once_over_the_export_message() {
    let server = StubServer::new(ReplyMutation::None);
    let session = server.session();
    let owner = counting(12);
    let seeds = export_user_seeds(server.client(&session), &owner).unwrap();
    assert_eq!(seeds, [SEED]);
    assert_eq!((server.posts(), owner.signs.get()), (1, 1));

    let exports = server.exports.borrow();
    let (address, signature, digest) = &exports[0];
    assert_eq!(address, &bs58::encode(owner.pubkey()).into_string());
    let message = export_message(&owner.pubkey(), Network::Devnet, digest);
    owner
        .inner
        .0
        .verifying_key()
        .verify_strict(
            &message,
            &ed25519_dalek::Signature::from_bytes(decode_ed25519_signature(signature).unwrap()),
        )
        .expect("an Export signature");

    let wrong = StubServer::new(ReplyMutation::PlaintextWrongResultVariant);
    let session = wrong.session();
    assert_eq!(
        code(export_user_seeds(wrong.client(&session), &owner).unwrap_err()),
        ErrorCode::ReplyBindingMismatch
    );
}

struct CountingSigner {
    inner: Key,
    signs: Cell<usize>,
}

impl OwnerSigner for CountingSigner {
    fn pubkey(&self) -> [u8; 32] {
        self.inner.pubkey()
    }

    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; 64], ClientError> {
        self.signs.set(self.signs.get() + 1);
        self.inner.sign_offchain(message)
    }
}

fn utxo_with_payload(tag: u8, len: usize) -> Utxo {
    Utxo {
        ciphertext: vec![tag; len],
        tag: [2; 32],
        salt: [3; 16],
        slot_index: u32::from(tag),
    }
}

/// A UTXO of this size is a quarter of an 11.2 MiB request: four exceed the 10 MiB ceiling and
/// two fit under it.
const QUARTER_OVER: usize = 700 * 1024;

#[test]
fn service_keys_splits_batches_before_signing_and_preserves_order() {
    let server = StubServer::new(ReplyMutation::None);
    let session = server.session();
    let signer = counting(12);
    let client = server.client(&session);
    let mut keys = ServiceKeys::new(client, &signer, None);
    let utxos: Vec<Utxo> = (1..=4)
        .map(|tag| utxo_with_payload(tag, QUARTER_OVER))
        .collect();

    let opened = keys.decrypt(&utxos).unwrap();
    let expected: Vec<Vec<u8>> = (1..=4).map(|tag| vec![tag; QUARTER_OVER]).collect();
    assert!(opened == expected);
    assert_eq!(*server.batch_sizes.borrow(), vec![2, 2]);
    // Pre-signing ceiling rejected the 4-item batch before prompting the signer.
    assert_eq!(signer.signs.get(), 2);

    // The nullifier secrets were cached from the first batch: no extra signature or post.
    let posts_before = server.posts();
    assert_eq!(keys.nullifier_secrets().unwrap(), [SECRET]);
    assert_eq!(server.posts(), posts_before);
    assert_eq!(signer.signs.get(), 2);

    // A single UTXO exceeding the request ceiling fails before signing or sending.
    let err = keys
        .decrypt(&[utxo_with_payload(9, 4 * QUARTER_OVER)])
        .expect_err("oversized single UTXO must fail");
    assert_eq!(code(err), ErrorCode::RequestTooLarge);
    assert_eq!(signer.signs.get(), 2);
    assert_eq!(server.posts(), posts_before);
}

fn counting(seed: u8) -> CountingSigner {
    CountingSigner {
        inner: Key::from_seed(seed),
        signs: Cell::new(0),
    }
}

#[test]
fn a_reply_with_the_wrong_number_of_plaintexts_is_refused() {
    let utxos: Vec<Utxo> = (1..=4).map(|tag| utxo_with_payload(tag, 500)).collect();

    for delta in [-1, 1] {
        let server = StubServer::new(ReplyMutation::None);
        let session = server.session();
        let signer = counting(12);
        let client = server.client(&session);
        let mut keys = ServiceKeys::new(client, &signer, None);

        server.plaintext_deltas.borrow_mut().push_back(delta);
        let err = keys.decrypt(&utxos).expect_err("miscounted reply");
        assert_eq!(code(err), ErrorCode::ReplyBindingMismatch, "{delta}");
        assert_eq!(*server.batch_sizes.borrow(), vec![4]);
        // The refused reply's nullifier secrets were not kept: the next use fetches them.
        let posts = server.posts();
        keys.nullifier_secrets().unwrap();
        assert_eq!(server.posts(), posts + 1);
        // The same batch with every plaintext present opens.
        assert_eq!(keys.decrypt(&utxos).unwrap().len(), utxos.len());
    }

    // Four of these split 2+2. The first half comes back one short and the second would come
    // back one over, so the total would match: each half is counted alone.
    let utxos: Vec<Utxo> = (1..=4)
        .map(|tag| utxo_with_payload(tag, QUARTER_OVER))
        .collect();
    let server = StubServer::new(ReplyMutation::None);
    let session = server.session();
    let signer = counting(12);
    let client = server.client(&session);
    let mut keys = ServiceKeys::new(client, &signer, None);
    server.plaintext_deltas.borrow_mut().extend([-1, 1]);
    let err = keys.decrypt(&utxos).expect_err("offsetting halves");
    assert_eq!(code(err), ErrorCode::ReplyBindingMismatch);
    assert_eq!(*server.batch_sizes.borrow(), vec![2]);
}

#[test]
fn an_invalid_grant_sends_nothing_and_prompts_no_signature() {
    let server = StubServer::new(ReplyMutation::None);
    let session = server.session();
    let client = server.client(&session);
    let owner = Key::from_seed(1);
    let grantee = counting(2);
    let valid = grant_for(
        &grantee.inner,
        NOW_MS - 500,
        NOW_MS - 500 + MAX_VIEW_GRANT_MS,
    )
    .sign(&owner)
    .unwrap();
    decrypt_items_with(client, &grantee, &[], Some(&valid)).expect("a valid grant is sent");
    assert_eq!((server.posts(), grantee.signs.get()), (1, 1));

    type Edit = fn(&mut ViewGrant);
    let cases: [(&str, ErrorCode, Edit); 9] = [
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
            "an owner of 31 bytes",
            ErrorCode::InvalidSignature,
            |grant| grant.owner = bs58::encode([1u8; 31]).into_string(),
        ),
        ("another grantee", ErrorCode::InvalidSignature, |grant| {
            grant.grantee = bs58::encode([3u8; 32]).into_string()
        }),
        ("another network", ErrorCode::NetworkMismatch, |grant| {
            grant.network = Network::Mainnet
        }),
        (
            "a window that has closed",
            ErrorCode::ExpiredRequest,
            |grant| grant.expiry_ms = NOW_MS,
        ),
        (
            "a window that has not opened",
            ErrorCode::ExpiredRequest,
            |grant| grant.not_before_ms = NOW_MS + 1,
        ),
        (
            "a window over thirty minutes",
            ErrorCode::ExpiredRequest,
            |grant| grant.expiry_ms = grant.not_before_ms + MAX_VIEW_GRANT_MS + 1,
        ),
        ("an inverted window", ErrorCode::ExpiredRequest, |grant| {
            grant.expiry_ms = grant.not_before_ms - 1
        }),
    ];
    for (name, expected, edit) in cases {
        let mut grant = valid.clone();
        edit(&mut grant);
        let err = decrypt_items_with(client, &grantee, &[utxo_item()], Some(&grant))
            .expect_err("invalid grant");
        assert_eq!(code(err), expected, "{name}");
        assert_eq!((server.posts(), grantee.signs.get()), (1, 1), "{name}");
    }
}

fn utxo_item() -> DecryptItem {
    DecryptItem {
        ciphertext: vec![1; 50],
        tag: [2; 32],
        salt: [3; 16],
        slot_index: 0,
        label: DecryptLabel::Transfer,
    }
}

#[test]
fn a_reply_is_opened_only_when_its_boot_proof_verifies_under_the_session_trust() {
    let refused = |server: &StubServer, session: &Session, name: &str| {
        let error = fetch_encryption_keys(server.client(session), &recipients()).expect_err(name);
        assert_eq!(code(error), ErrorCode::BootProofUnverified, "{name}");
    };

    let server = StubServer::new(ReplyMutation::None);
    let session = server.session();
    // A verified reply comes with the hash of the manifest the replica runs.
    let (_, manifest_hash) = fetch_encryption_keys(server.client(&session), &recipients()).unwrap();
    assert_eq!(
        manifest_hash,
        qos_core::protocol::services::boot::manifest::canonical_json_hash(&server.manifest)
    );

    let stranger = operator(2);
    let mut other_set = server.trust.clone();
    other_set.manifest_set.members[0].public_key = stranger.1.pub_key.clone();
    let other_session = mock_root_session(other_set, || NOW_MS);
    refused(
        &server,
        &other_session,
        "a trust that pins another operator",
    );

    let early = mock_root_session(server.trust.clone(), || NOW_MS - 60_001);
    refused(&server, &early, "an attestation from the future");

    let mut other_replica = StubServer::new(ReplyMutation::None);
    other_replica.boot.ephemeral_public_key[1] ^= 1;
    let session = other_replica.session();
    refused(&other_replica, &session, "a Boot Proof for another key");

    // Under the AWS root the mock chain is not trusted, and nothing verified earlier on
    // another session carries over.
    let mut production = server.session();
    production.root_der = aws_root_der().unwrap();
    refused(&server, &production, "the production root");
    // The session that verified this replica's proof under the mock root still has it.
    assert_eq!(server.posts(), 4);
}

#[cfg(feature = "operator")]
#[test]
fn the_operator_probe_verifies_the_endpoint_and_returns_the_manifest_it_runs() {
    use qos_core::protocol::services::boot::manifest::canonical_json_hash;

    use crate::attestation::now_ms;
    use crate::operator::{probe, verify_live_replica};

    // The probe reads the system clock, which is after the mock attestation timestamp.
    let server = StubServer::new(ReplyMutation::None);
    let session = mock_root_session(server.trust.clone(), now_ms);
    assert_eq!(
        probe(&session, &server).unwrap(),
        canonical_json_hash(&server.manifest)
    );
    // The enclave takes no API key.
    assert_eq!(
        *server.posts.borrow(),
        [(
            "https://example.test/v1/decryption/operations".to_owned(),
            None
        )]
    );

    let mut other_set = server.trust.clone();
    other_set.manifest_set.members[0].public_key = operator(2).1.pub_key;
    let error = probe(&mock_root_session(other_set, now_ms), &server).unwrap_err();
    assert_eq!(code(error), ErrorCode::BootProofUnverified);

    let wrong_result = StubServer::new(ReplyMutation::PlaintextWrongResultVariant);
    let session = mock_root_session(wrong_result.trust.clone(), now_ms);
    let error = probe(&session, &wrong_result).unwrap_err();
    assert_eq!(code(error), ErrorCode::ReplyBindingMismatch);

    // The public entry point trusts the AWS root, which the mock chain does not reach.
    let error = verify_live_replica("https://example.test", &server.trust, &server).unwrap_err();
    assert_eq!(code(error), ErrorCode::BootProofUnverified);

    assert!(matches!(
        verify_live_replica("http://example.test", &server.trust, &server),
        Err(ClientError::InvalidServiceConfig)
    ));
    assert_eq!(server.posts(), 3);
}

#[cfg(feature = "operator")]
mod request_key_route {
    use qos_core::protocol::services::boot::manifest::canonical_json_hash;
    use spr_decryption_wire::protocol::REQUEST_KEY_PROOF_TYPE;

    use super::*;
    use crate::operator::{verify_request_key, AttestedRequestKey};

    /// A request-key answer in which `payload` is signed by the replica of `server`.
    fn answer(server: &StubServer, payload: &str) -> Value {
        let boot = &server.boot;
        let base64 = base64::engine::general_purpose::STANDARD;
        json!({
            "appProof": server.sign_proof(payload),
            "bootProof": {
                "awsAttestationDocB64": base64.encode(&boot.attestation),
                "ephemeralPublicKeyHex": encode_lower_hex(&boot.ephemeral_public_key),
                "qosManifestEnvelopeB64": base64.encode(&boot.manifest_envelope),
            },
        })
    }

    fn payload(r#type: &str, request_public_key: &[u8]) -> String {
        canonicalize_json_value(&json!({
            "type": r#type,
            "request_public_key": encode_lower_hex(request_public_key),
            "timestampMs": ATTESTED_MS.to_string(),
        }))
        .unwrap()
    }

    fn verify(server: &StubServer, answer: &Value) -> Result<AttestedRequestKey, ClientError> {
        verify_request_key(
            qos_nsm::mock::MOCK_ROOT_CERT_DER,
            answer.to_string().as_bytes(),
            (&server.trust).into(),
            NOW_MS,
        )
    }

    #[test]
    fn an_operator_accepts_only_a_key_the_attested_replica_signed() {
        let key = request_key().public_key().to_bytes();
        let valid = payload(REQUEST_KEY_PROOF_TYPE, &key);
        let server = StubServer::new(ReplyMutation::None);
        assert_eq!(
            verify(&server, &answer(&server, &valid)).unwrap(),
            AttestedRequestKey {
                request_public_key: key.clone(),
                manifest_hash: canonical_json_hash(&server.manifest),
            }
        );

        let refused = |answer: &Value, expected: ErrorCode, name: &str| {
            let error = verify(&server, answer).expect_err(name);
            assert_eq!(code(error), expected, "{name}");
        };
        refused(
            &answer(&server, &payload(SERVICE_PROOF_TYPE, &key)),
            ErrorCode::ReplyBindingMismatch,
            "a payload of another type",
        );
        let mut above_the_modulus = key.clone();
        above_the_modulus[..2].fill(0xff);
        for bad in [&above_the_modulus[..], &key[1..], &[]] {
            refused(
                &answer(&server, &payload(REQUEST_KEY_PROOF_TYPE, bad)),
                ErrorCode::InvalidPublicKey,
                "a key that fails the FIPS 203 check",
            );
        }
        refused(
            &answer(&server, &format!(" {valid}")),
            ErrorCode::InvalidCanonicalJson,
            "a payload that is not canonical",
        );
        // An edge or network attacker swaps the key and keeps the signature.
        let other = FrameSecretKey::generate().public_key().to_bytes();
        let mut swapped = answer(&server, &valid);
        swapped["appProof"]["proof_payload"] = payload(REQUEST_KEY_PROOF_TYPE, &other).into();
        refused(&swapped, ErrorCode::InvalidSignature, "a swapped key");
        let mut no_boot_proof = answer(&server, &valid);
        no_boot_proof["bootProof"] = Value::Null;
        refused(
            &no_boot_proof,
            ErrorCode::InvalidCanonicalJson,
            "no Boot Proof",
        );
        let mut extra = answer(&server, &valid);
        extra["extra"] = json!(1);
        refused(&extra, ErrorCode::UnknownJsonField, "an unknown field");

        for (mutation, expected) in [
            (
                ReplyMutation::ProofWrongScheme,
                ErrorCode::TurnkeyEvidenceInvalid,
            ),
            (
                ReplyMutation::ProofHighSSignature,
                ErrorCode::HighSSignature,
            ),
        ] {
            let server = StubServer::new(mutation);
            let error = verify(&server, &answer(&server, &valid)).unwrap_err();
            assert_eq!(code(error), expected);
        }

        // Another deployment's operators, and the real AWS root the mock chain does not reach.
        let mut other_set = StubServer::new(ReplyMutation::None);
        other_set.trust.manifest_set.members[0].public_key = operator(2).1.pub_key;
        let error = verify(&other_set, &answer(&other_set, &valid)).unwrap_err();
        assert_eq!(code(error), ErrorCode::BootProofUnverified);
        let error = verify_request_key(
            &aws_root_der().unwrap(),
            answer(&server, &valid).to_string().as_bytes(),
            (&server.trust).into(),
            NOW_MS,
        )
        .unwrap_err();
        assert_eq!(code(error), ErrorCode::BootProofUnverified);
    }
}
