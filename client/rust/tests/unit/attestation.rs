//! Boot Proof verification tests. Covers INV-15 (the attestation verifies through `qos_nsm`
//! under the AWS Nitro root and under no other), INV-16 (`user_data`, PCR0-3, PCR17, replica
//! key, and timestamp bindings), and INV-17 (manifest approval by the pinned manifest set).
//!
//! Attestation documents come from `qos_nsm`'s `MockNsm`: genuine COSE_Sign1 documents signed
//! by its mock PKI, verified here by the same `qos_nsm` code as an AWS one. A test that wants
//! them trusted verifies under [`MOCK_ROOT_CERT_DER`], as [`mock_root_session`] does.

use qos_core::protocol::services::boot::manifest::{
    canonical_json_hash, ManifestEnvelopeV2, ManifestV2, VersionedManifestEnvelope,
};
use qos_core::protocol::services::boot::{
    Approval, Manifest, ManifestEnvelope, ManifestSet, PatchSet, PivotConfig, QuorumMember,
};
use qos_core::protocol::QosHash;
use qos_nsm::mock::{
    MockNsm, MOCK_ATTESTATION_DOC_TIMESTAMP, MOCK_NSM_ATTESTATION_DOCUMENT, MOCK_ROOT_CERT_DER,
};
use qos_nsm::types::{NsmRequest, NsmResponse};
use qos_nsm::NsmProvider;
use qos_p256::P256Pair;
use sha2::{Digest, Sha256, Sha384};
use spr_decryption_wire::encoding::encode_lower_hex;
use spr_decryption_wire::frame::FrameSecretKey;
use spr_decryption_wire::protocol::Network;
use spr_decryption_wire::trust::{ManifestSet as PinnedSet, ManifestSetMember};

use super::*;
use crate::connection::Session;

const MANIFEST_ENVELOPE: &[u8] = include_bytes!(
    "../../../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json"
);
const AWS_ROOT_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

/// The timestamp `MockNsm` writes into every document.
pub(crate) const ATTESTED_MS: u64 = MOCK_ATTESTATION_DOC_TIMESTAMP;

/// A session that trusts the mock PKI root in place of the AWS Nitro root and reads `now_ms`.
pub(crate) fn mock_root_session(trust: NetworkTrust, now_ms: fn() -> u64) -> Session {
    let mut session = Session::new(trust, "https://example.test".into()).unwrap();
    session.root_der = MOCK_ROOT_CERT_DER.to_vec();
    session.now_ms = now_ms;
    session
}

/// A replica's QOS public key whose signing half belongs to `signing_secret`.
pub(crate) fn replica_key(signing_secret: &[u8; 32]) -> [u8; QOS_P256_PUBLIC_LEN] {
    let point = p256::ecdsa::SigningKey::from_slice(signing_secret)
        .unwrap()
        .verifying_key()
        .to_encoded_point(false);
    [point.as_bytes(), point.as_bytes()]
        .concat()
        .try_into()
        .unwrap()
}

/// A manifest-set operator: the key that approves and the member record that names it.
pub(crate) type Operator = (P256Pair, QuorumMember);

pub(crate) fn operator(seed: u8) -> Operator {
    let pair = P256Pair::from_master_seed(&zeroize::Zeroizing::new([seed; 32])).unwrap();
    let member = QuorumMember {
        alias: format!("operator-{seed}"),
        pub_key: pair.public_key().to_bytes(),
    };
    (pair, member)
}

/// The fixture manifest with `operators` as its manifest set.
pub(crate) fn manifest_under(threshold: u32, operators: &[&Operator]) -> ManifestV2 {
    let envelope: ManifestEnvelopeV2 = serde_json::from_slice(MANIFEST_ENVELOPE).unwrap();
    ManifestV2 {
        manifest_set: ManifestSet {
            threshold,
            members: operators.iter().map(|(_, member)| member.clone()).collect(),
        },
        ..envelope.manifest
    }
}

/// The envelope in which each of `signers` approves `manifest` exactly as given.
pub(crate) fn approved(manifest: &ManifestV2, signers: &[&Operator]) -> Vec<u8> {
    let hash = canonical_json_hash(manifest);
    serde_json::to_vec(&ManifestEnvelopeV2 {
        manifest: manifest.clone(),
        manifest_set_approvals: signers
            .iter()
            .map(|(pair, member)| Approval {
                signature: pair.sign(&hash).unwrap(),
                member: member.clone(),
            })
            .collect(),
        share_set_approvals: Vec::new(),
    })
    .unwrap()
}

/// The request key every trust in these tests pins.
pub(crate) fn request_key() -> FrameSecretKey {
    FrameSecretKey::from_seed(&[6; 64])
}

/// A trust that pins exactly what `manifest` declares, and [`request_key`].
pub(crate) fn trust_pinning(manifest: &ManifestV2) -> NetworkTrust {
    let trust = NetworkTrust {
        network: Network::Devnet,
        namespace: manifest.namespace.name.clone(),
        manifest_set: PinnedSet {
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
        },
        quorum_public_key: manifest.namespace.quorum_key.clone(),
        request_public_key: request_key().public_key().to_bytes(),
    };
    trust.validate().unwrap();
    trust
}

/// PCR17 as QOS extends it for a live enclave, written out so that the fixtures do not take it
/// from the verifier under test.
fn live_manifest_pcr17(manifest_hash: &[u8], ephemeral: &[u8]) -> Vec<u8> {
    let preimage = format!(
        r#"{{"domain":"qos-live-manifest-pcr-commitment-v1","ephemeralPublicKey":"{}","manifestHash":"{}"}}"#,
        encode_lower_hex(ephemeral),
        encode_lower_hex(manifest_hash),
    );
    Sha384::new()
        .chain_update([0u8; 48])
        .chain_update(Sha384::digest(preimage))
        .finalize()
        .to_vec()
}

/// What an enclave asks its NSM to attest. A test changes one field and attests it.
#[derive(Clone)]
pub(crate) struct Claims {
    user_data: Vec<u8>,
    public_key: Vec<u8>,
    nonce: Option<Vec<u8>>,
    /// PCR0-3, then PCR17.
    pcrs: [Vec<u8>; 5],
}

impl Claims {
    /// The claims of an enclave running `manifest` with the replica key `ephemeral`.
    pub(crate) fn of(manifest: &ManifestV2, ephemeral: &[u8]) -> Self {
        let hash = canonical_json_hash(manifest);
        let enclave = &manifest.enclave;
        Self {
            user_data: hash.to_vec(),
            public_key: ephemeral.to_vec(),
            nonce: None,
            pcrs: [
                enclave.pcr0.clone(),
                enclave.pcr1.clone(),
                enclave.pcr2.clone(),
                enclave.pcr3.clone(),
                live_manifest_pcr17(&hash, ephemeral),
            ],
        }
    }

    /// The COSE_Sign1 document the mock NSM signs for these claims, at [`ATTESTED_MS`].
    pub(crate) fn attest(&self) -> Vec<u8> {
        let nsm = [0, 1, 2, 3, 17]
            .into_iter()
            .zip(&self.pcrs)
            .fold(MockNsm::new(), |nsm, (index, pcr)| {
                nsm.with_pcr(index, pcr.clone())
            });
        let NsmResponse::Attestation { document } =
            nsm.nsm_process_request(NsmRequest::Attestation {
                user_data: Some(self.user_data.clone()),
                nonce: self.nonce.clone(),
                public_key: Some(self.public_key.clone()),
            })
        else {
            panic!("the mock NSM attests");
        };
        document
    }
}

/// One change to an otherwise valid input.
type Edit<T> = fn(&mut T);

fn refused<T: std::fmt::Debug>(result: Result<T, TvcError>, name: &str) {
    assert_eq!(
        result.expect_err(name).code,
        ErrorCode::BootProofUnverified,
        "{name}"
    );
}

/// A manifest approved by its two operators, the trust pinning it, and a replica key.
struct Replica {
    manifest: ManifestV2,
    trust: NetworkTrust,
    key: [u8; QOS_P256_PUBLIC_LEN],
    envelope: Vec<u8>,
}

impl Replica {
    fn new() -> Self {
        let (first, second) = (operator(1), operator(2));
        let manifest = manifest_under(2, &[&first, &second]);
        Self {
            trust: trust_pinning(&manifest),
            key: [0x04; QOS_P256_PUBLIC_LEN],
            envelope: approved(&manifest, &[&first, &second]),
            manifest,
        }
    }

    fn boot(&self, claims: &Claims) -> BootProof {
        BootProof {
            attestation: claims.attest(),
            ephemeral_public_key: self.key,
            manifest_envelope: self.envelope.clone(),
        }
    }

    /// Under the mock root.
    fn verify(&self, boot: &BootProof, now_ms: u64) -> Result<VerifiedBoot, TvcError> {
        verify_boot_proof(
            MOCK_ROOT_CERT_DER,
            &self.key,
            boot,
            (&self.trust).into(),
            now_ms,
        )
    }
}

#[test]
fn the_production_root_is_the_aws_nitro_root() {
    let session = Session::new(Replica::new().trust, "https://example.test".into()).unwrap();
    assert_eq!(session.root_der, aws_root_der().unwrap());
    assert_eq!(
        encode_lower_hex(&Sha256::digest(&session.root_der)),
        AWS_ROOT_SHA256
    );
}

#[test]
fn an_attestation_under_the_trusted_root_is_accepted_and_each_binding_is_enforced() {
    let replica = Replica::new();
    let claims = Claims::of(&replica.manifest, &replica.key);
    let boot = replica.boot(&claims);
    assert_eq!(
        replica.verify(&boot, ATTESTED_MS).unwrap(),
        VerifiedBoot {
            manifest_hash: canonical_json_hash(&replica.manifest),
            attestation_ms: ATTESTED_MS,
        }
    );

    let cases: [(&str, Edit<Claims>); 8] = [
        ("another manifest hash in user_data", |claims| {
            claims.user_data[0] ^= 1
        }),
        ("no user_data bytes", |claims| claims.user_data.clear()),
        ("another PCR0", |claims| claims.pcrs[0][0] ^= 1),
        ("another PCR1", |claims| claims.pcrs[1][0] ^= 1),
        ("another PCR2", |claims| claims.pcrs[2][0] ^= 1),
        ("another PCR3", |claims| claims.pcrs[3][0] ^= 1),
        ("another PCR17", |claims| claims.pcrs[4][0] ^= 1),
        ("a nonce", |claims| claims.nonce = Some(vec![1])),
    ];
    for (name, edit) in cases {
        let mut changed = claims.clone();
        edit(&mut changed);
        refused(replica.verify(&replica.boot(&changed), ATTESTED_MS), name);
    }

    // Three keys must be one: the attested key, the Boot Proof's, and the App Proof's. Each
    // proof here is consistent in everything else, so only that comparison can refuse it.
    let mut other_key = replica.key;
    other_key[1] ^= 1;
    let mut names_other = boot.clone();
    names_other.ephemeral_public_key = other_key;
    refused(
        replica.verify(&names_other, ATTESTED_MS),
        "the Boot Proof names a key the document does not attest",
    );
    let mut for_other = replica.boot(&Claims::of(&replica.manifest, &other_key));
    for_other.ephemeral_public_key = other_key;
    refused(
        replica.verify(&for_other, ATTESTED_MS),
        "the App Proof key is not the attested key",
    );
    verify_boot_proof(
        MOCK_ROOT_CERT_DER,
        &other_key,
        &for_other,
        (&replica.trust).into(),
        ATTESTED_MS,
    )
    .expect("the same proof verifies for the key it attests");

    // The attested manifest is not the approved one in the envelope.
    let mut other_manifest = replica.manifest.clone();
    other_manifest.namespace.nonce += 1;
    refused(
        replica.verify(
            &replica.boot(&Claims::of(&other_manifest, &replica.key)),
            ATTESTED_MS,
        ),
        "a document for another manifest",
    );
}

#[test]
fn the_attestation_timestamp_is_at_most_the_clock_skew_in_the_future() {
    let replica = Replica::new();
    let boot = replica.boot(&Claims::of(&replica.manifest, &replica.key));
    replica
        .verify(&boot, ATTESTED_MS - MAX_CLOCK_SKEW_MS)
        .unwrap();
    refused(
        replica.verify(&boot, ATTESTED_MS - MAX_CLOCK_SKEW_MS - 1),
        "one millisecond past the skew",
    );
    refused(replica.verify(&boot, 0), "a clock that reads zero");
    // The chain is validated at the attestation timestamp, not at the clock: the mock PKI
    // expires in 2120 and this clock reads 2122.
    replica
        .verify(&boot, ATTESTED_MS + 100 * 365 * 86_400_000)
        .unwrap();
}

#[test]
fn a_document_that_is_not_what_the_leaf_signed_is_refused() {
    let replica = Replica::new();
    let boot = replica.boot(&Claims::of(&replica.manifest, &replica.key));
    replica.verify(&boot, ATTESTED_MS).unwrap();

    let last = boot.attestation.len() - 1;
    // The module ID sits inside the signed payload and nothing else checks its value.
    let module_id = b"mock_module_id";
    let in_payload = boot
        .attestation
        .windows(module_id.len())
        .position(|window| window == module_id)
        .unwrap();
    for (name, index) in [("the signature", last), ("the payload", in_payload)] {
        let mut changed = boot.clone();
        changed.attestation[index] ^= 1;
        refused(replica.verify(&changed, ATTESTED_MS), name);
    }
    for (name, attestation) in [
        ("no document", Vec::new()),
        ("a truncated document", boot.attestation[..last].to_vec()),
        ("bytes that are not CBOR", b"no".to_vec()),
    ] {
        let changed = BootProof {
            attestation,
            ..boot.clone()
        };
        refused(replica.verify(&changed, ATTESTED_MS), name);
    }
}

#[test]
fn the_production_root_refuses_a_document_chained_to_another_root() {
    let replica = Replica::new();
    let boot = replica.boot(&Claims::of(&replica.manifest, &replica.key));
    refused(
        verify_boot_proof(
            &aws_root_der().unwrap(),
            &replica.key,
            &boot,
            (&replica.trust).into(),
            ATTESTED_MS,
        ),
        "the AWS root",
    );
    replica
        .verify(&boot, ATTESTED_MS)
        .expect("the same proof under the root it chains to");
}

/// `MOCK_NSM_ATTESTATION_DOCUMENT` is a document a real Nitro NSM signed in 2022. No manifest
/// for it exists, so this covers the production root, the chain, and the COSE signature, and
/// not the manifest bindings.
#[test]
fn a_real_aws_attestation_verifies_under_the_production_root_at_its_own_timestamp() {
    let attested_secs = unsafe_attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT)
        .unwrap()
        .timestamp
        / 1000;
    let aws_root = aws_root_der().unwrap();
    let document =
        attestation_doc_from_der(MOCK_NSM_ATTESTATION_DOCUMENT, &aws_root, attested_secs).unwrap();
    assert_eq!(document.timestamp, MOCK_ATTESTATION_DOC_TIMESTAMP);

    // Its leaf certificate is valid for three hours.
    assert!(attestation_doc_from_der(
        MOCK_NSM_ATTESTATION_DOCUMENT,
        &aws_root,
        attested_secs + 4 * 3600
    )
    .is_err());
    assert!(attestation_doc_from_der(
        MOCK_NSM_ATTESTATION_DOCUMENT,
        MOCK_ROOT_CERT_DER,
        attested_secs
    )
    .is_err());
}

#[test]
fn the_pinned_manifest_set_approves_the_boot_manifest() {
    let VersionedManifestEnvelope::V2(envelope) =
        VersionedManifestEnvelope::try_from_slice_compat(MANIFEST_ENVELOPE).unwrap()
    else {
        panic!("fixture envelope is v2");
    };
    let manifest = &envelope.manifest;
    let trust = trust_pinning(manifest);
    let approved = approved_manifest(MANIFEST_ENVELOPE, (&trust).into()).unwrap();
    assert_eq!(approved.hash, canonical_json_hash(manifest));
    let enclave = &manifest.enclave;
    assert_eq!(
        approved.pcrs,
        [&enclave.pcr0, &enclave.pcr1, &enclave.pcr2, &enclave.pcr3].map(Clone::clone)
    );

    let mut foreign = trust.clone();
    foreign.manifest_set.members[0].alias = "someone-else".into();
    refused(
        approved_manifest(MANIFEST_ENVELOPE, (&foreign).into()).map(|_| ()),
        "another alias",
    );

    // A manifest changed after it was approved no longer matches its approvals.
    let mut parsed: serde_json::Value = serde_json::from_slice(MANIFEST_ENVELOPE).unwrap();
    parsed["manifest"]["namespace"]["name"] = serde_json::json!("other-namespace");
    let mut renamed = trust.clone();
    renamed.namespace = "other-namespace".into();
    refused(
        approved_manifest(&serde_json::to_vec(&parsed).unwrap(), (&renamed).into()).map(|_| ()),
        "a changed manifest",
    );

    parsed["manifest"]["namespace"]["name"] = serde_json::json!(manifest.namespace.name.clone());
    parsed["manifestSetApprovals"] = serde_json::json!([]);
    refused(
        approved_manifest(&serde_json::to_vec(&parsed).unwrap(), (&trust).into()).map(|_| ()),
        "no approvals",
    );
    refused(
        approved_manifest(b"{}", (&trust).into()).map(|_| ()),
        "no manifest",
    );
}

/// Each envelope here carries valid approvals from the whole pinned set over the manifest as
/// changed, so the approval check passes and only the named rule can refuse it.
#[test]
fn an_approved_manifest_is_still_refused_for_each_production_rule() {
    let (first, second) = (operator(1), operator(2));
    let set = [&first, &second];
    let manifest = manifest_under(2, &set);
    let trust = trust_pinning(&manifest);
    approved_manifest(&approved(&manifest, &set), (&trust).into()).unwrap();

    let cases: [(&str, Edit<ManifestV2>); 4] = [
        ("debug mode", |manifest| manifest.pivot.debug_mode = true),
        ("a pivot environment", |manifest| {
            manifest.pivot.env = serde_json::from_value(
                serde_json::json!({ "FOO": { "plain": { "value": "bar" } } }),
            )
            .unwrap();
        }),
        ("another namespace", |manifest| {
            manifest.namespace.name = "other-namespace".into()
        }),
        ("another Quorum key", |manifest| {
            manifest.namespace.quorum_key[1] ^= 1
        }),
    ];
    for (name, edit) in cases {
        let mut changed = manifest.clone();
        edit(&mut changed);
        let envelope = approved(&changed, &set);
        VersionedManifestEnvelope::try_from_slice_compat(&envelope)
            .unwrap()
            .check_approvals()
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        refused(
            approved_manifest(&envelope, (&trust).into()).map(|_| ()),
            name,
        );
    }

    // The image is not pinned: an approved manifest for another one is accepted, and its own
    // PCRs are what the attestation must then carry.
    let mut rebuilt = manifest.clone();
    rebuilt.enclave.pcr2[0] ^= 1;
    let accepted = approved_manifest(&approved(&rebuilt, &set), (&trust).into()).unwrap();
    assert_eq!(accepted.pcrs[2], rebuilt.enclave.pcr2);
    assert_eq!(accepted.hash, canonical_json_hash(&rebuilt));
}

#[test]
fn a_manifest_needs_a_threshold_of_approvals_from_the_pinned_set() {
    let (first, second, outsider) = (operator(1), operator(2), operator(3));
    let manifest = manifest_under(2, &[&first, &second]);
    let trust = trust_pinning(&manifest);
    let check = |envelope: &[u8]| approved_manifest(envelope, (&trust).into()).map(|_| ());
    check(&approved(&manifest, &[&first, &second])).unwrap();

    refused(
        check(&approved(&manifest, &[&first])),
        "one approval where the threshold is two",
    );
    refused(
        check(&approved(&manifest, &[&first, &first])),
        "the same member approving twice",
    );
    refused(
        check(&approved(&manifest, &[&first, &outsider])),
        "a second approval from a key outside the set",
    );
    let mut forged =
        serde_json::from_slice::<ManifestEnvelopeV2>(&approved(&manifest, &[&first, &outsider]))
            .unwrap();
    forged.manifest_set_approvals[1].member = second.1.clone();
    refused(
        check(&serde_json::to_vec(&forged).unwrap()),
        "the outsider's signature filed under a member's name",
    );

    let widened = manifest_under(2, &[&first, &outsider]);
    refused(
        check(&approved(&widened, &[&first, &outsider])),
        "a manifest that names the outsider in its own set",
    );
    let lowered = manifest_under(1, &[&first, &second]);
    refused(
        check(&approved(&lowered, &[&first])),
        "a manifest that lowers its own threshold",
    );
    let grown = manifest_under(2, &[&first, &second, &outsider]);
    refused(
        check(&approved(&grown, &[&first, &second])),
        "a manifest that adds a member to its own set",
    );
}

/// Each envelope carries the pinned set's valid approvals, so only its encoding can refuse it.
#[test]
fn an_approved_envelope_is_refused_unless_it_is_strict_v2_json() {
    let (first, second) = (operator(1), operator(2));
    let set = [&first, &second];
    let manifest = manifest_under(2, &set);
    let trust = trust_pinning(&manifest);
    let approvals = |hash: &[u8]| {
        set.iter()
            .map(|(pair, member)| Approval {
                signature: pair.sign(hash).unwrap(),
                member: member.clone(),
            })
            .collect()
    };

    let unversioned = Manifest {
        namespace: manifest.namespace.clone(),
        pivot: PivotConfig {
            hash: manifest.pivot.hash,
            restart: manifest.pivot.restart,
            bridge_config: manifest.pivot.bridge_config.clone(),
            debug_mode: false,
            args: manifest.pivot.args.clone(),
        },
        manifest_set: manifest.manifest_set.clone(),
        share_set: manifest.share_set.clone(),
        enclave: manifest.enclave.clone(),
        patch_set: PatchSet {
            threshold: 0,
            members: Vec::new(),
        },
    };
    let v1 = serde_json::to_vec(&ManifestEnvelope {
        manifest_set_approvals: approvals(&unversioned.qos_hash()),
        manifest: unversioned,
        share_set_approvals: Vec::new(),
    })
    .unwrap();
    let parsed = VersionedManifestEnvelope::try_from_slice_compat(&v1).unwrap();
    assert!(matches!(parsed, VersionedManifestEnvelope::V1(_)));
    parsed.check_approvals().unwrap();
    refused(
        approved_manifest(&v1, (&trust).into()).map(|_| ()),
        "a v1 envelope",
    );

    // The share-set approvals are not checked, so one may carry any alias.
    let v2 = serde_json::to_vec(&ManifestEnvelopeV2 {
        manifest_set_approvals: approvals(&canonical_json_hash(&manifest)),
        manifest,
        share_set_approvals: vec![Approval {
            signature: Vec::new(),
            member: QuorumMember {
                alias: "?".into(),
                pub_key: Vec::new(),
            },
        }],
    })
    .unwrap();
    approved_manifest(&v2, (&trust).into()).unwrap();

    let duplicate = [br#"{"shareSetApprovals":[],"#, &v2[1..]].concat();
    refused(
        approved_manifest(&duplicate, (&trust).into()).map(|_| ()),
        "a duplicate key",
    );

    let mut invalid_utf8 = v2;
    let alias = invalid_utf8
        .windows(3)
        .position(|window| window == br#""?""#)
        .unwrap();
    invalid_utf8[alias + 1] = 0xff;
    refused(
        approved_manifest(&invalid_utf8, (&trust).into()).map(|_| ()),
        "invalid UTF-8",
    );
}
