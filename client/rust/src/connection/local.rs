//! Unattested loopback connector (`local-dev` feature only).
//! The endpoint must be loopback HTTP and discovery must match the shared testkit fixture.

use qos_p256::encrypt::P256EncryptPublic;
use serde::Deserialize;
use spr_decryption_wire::constants::{
    API_VERSION, QOS_P256_PUBLIC_LEN, SEC1_UNCOMPRESSED_LEN, SHA256_LEN, SHA384_LEN,
    TVC_APP_PROOF_SCHEME, TVC_QOS_PING_PROOF_TYPE,
};
use spr_decryption_wire::decryption_service::SERVICE_PROOF_TYPE;
use spr_decryption_wire::digest::sha256;
use spr_decryption_wire::encoding::{
    decode_lower_hex, is_rfc8785, jcs_serialize, parse_strict_json,
};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::types::{
    AppProof, ManifestSetMember, ManifestSetPolicy, Network, OperationKind, QosPingChallenge,
    QosPingRequest, QosPingResponse, ReleasePolicy, ServiceInfo, SignedReleasePolicy,
};

use super::session::{ephemeral_key, join, verify_app_signature, Session};
use super::transport::Transport;
use crate::attestation::{now_ms, IdentityPcrs};
use crate::ClientError;

const MAX_DISCOVERY_BYTES: usize = 64 * 1024;
const TESTKIT_JSON: &str = include_str!("../../../../tests/fixtures/local-testkit.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Testkit {
    version: u8,
    release_id: String,
    quorum_key_id: String,
    security_domain_label: String,
    manifest_label: String,
    executable_label: String,
    quorum_public_key: String,
    ephemeral_public_key: String,
    operations: Vec<OperationKind>,
}

pub(crate) fn connect<T: Transport>(
    endpoint: String,
    transport: T,
) -> Result<(Session<()>, T), ClientError> {
    require_loopback(&endpoint)?;
    let testkit: Testkit = parse_strict_json(TESTKIT_JSON)?;
    if testkit.version != 1 {
        return Err(TvcError::new(ErrorCode::DiscoveryUntrusted).into());
    }
    let info_bytes = transport.get(&join(&endpoint, "/v1/info"), MAX_DISCOVERY_BYTES)?;
    let info_text = std::str::from_utf8(&info_bytes)
        .map_err(|_| TvcError::new(ErrorCode::DiscoveryUntrusted))?;
    let info: ServiceInfo = parse_strict_json(info_text)?;
    let release = release_for(&testkit, &info)?;
    bind_discovery(&info, &release)?;
    let (body, payload) = ping_challenge(&info.quorum_public_key)?;
    let ping_bytes = transport.post(&join(&endpoint, "/v1/ping"), &body, MAX_DISCOVERY_BYTES)?;
    let ping_text = std::str::from_utf8(&ping_bytes)
        .map_err(|_| TvcError::new(ErrorCode::BootProofUnverified))?;
    let proof = verify_ping(ping_text, &payload)?;
    let expected = ephemeral_key(&decode_lower_hex(&testkit.ephemeral_public_key)?)?;
    if ephemeral_key(&proof.public_key)? != expected {
        return Err(TvcError::new(ErrorCode::DiscoveryUntrusted).into());
    }
    let session = Session::verified_local(endpoint, release, expected, now_ms);
    Ok((session, transport))
}

fn require_loopback(endpoint: &str) -> Result<(), ClientError> {
    let url =
        reqwest::Url::parse(endpoint).map_err(|_| TvcError::new(ErrorCode::DiscoveryUntrusted))?;
    let host = url.host_str();
    if url.scheme() != "http"
        || !matches!(host, Some("127.0.0.1" | "localhost" | "::1"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(TvcError::new(ErrorCode::DiscoveryUntrusted).into());
    }
    Ok(())
}

fn bind_discovery(info: &ServiceInfo, signed: &SignedReleasePolicy) -> Result<(), TvcError> {
    let policy = &signed.policy;
    if info.network != policy.network {
        return Err(TvcError::new(ErrorCode::NetworkMismatch));
    }
    if info.version != API_VERSION {
        return Err(TvcError::new(ErrorCode::UnsupportedVersion));
    }
    if info.proof_type != SERVICE_PROOF_TYPE {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch));
    }
    if info.security_domain_id != policy.security_domain_id
        || info.quorum_key_id != policy.quorum_key_id
        || info.quorum_public_key != policy.quorum_public_key
        || info.supported_operations != policy.allowed_operations
        || info.max_encrypted_request_bytes != u64::from(policy.max_encrypted_request_bytes)
        || info.max_encrypted_response_bytes != u64::from(policy.max_encrypted_response_bytes)
    {
        return Err(TvcError::new(ErrorCode::ReleaseBindingMismatch));
    }
    if info.quorum_key_epoch != policy.quorum_key_epoch {
        return Err(TvcError::new(ErrorCode::QuorumKeyEpochMismatch));
    }
    Ok(())
}

fn ping_challenge(quorum_public_key: &[u8]) -> Result<(String, String), ClientError> {
    if quorum_public_key.len() != QOS_P256_PUBLIC_LEN {
        return Err(TvcError::new(ErrorCode::InvalidPublicKey).into());
    }
    let encryption = P256EncryptPublic::from_bytes(&quorum_public_key[..SEC1_UNCOMPRESSED_LEN])
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let mut challenge = [0u8; SHA256_LEN];
    getrandom::getrandom(&mut challenge).map_err(|_| ClientError::Entropy)?;
    let payload = jcs_serialize(&QosPingChallenge {
        r#type: TVC_QOS_PING_PROOF_TYPE.into(),
        version: API_VERSION,
        challenge,
    })?;
    let encrypted = encryption
        .encrypt(payload.as_bytes())
        .map_err(|_| TvcError::new(ErrorCode::InvalidPublicKey))?;
    let body = jcs_serialize(&QosPingRequest {
        version: API_VERSION,
        encrypted_challenge: encrypted,
    })?;
    Ok((body, payload))
}

fn verify_ping(text: &str, payload: &str) -> Result<AppProof, TvcError> {
    if !is_rfc8785(text) {
        return Err(TvcError::new(ErrorCode::InvalidCanonicalJson));
    }
    let parsed: QosPingResponse = parse_strict_json(text)?;
    if parsed.version != API_VERSION
        || parsed.tvc_app_proof.scheme != TVC_APP_PROOF_SCHEME
        || parsed.tvc_app_proof.proof_payload != payload
    {
        return Err(TvcError::new(ErrorCode::TurnkeyEvidenceInvalid));
    }
    verify_app_signature(&parsed.tvc_app_proof)?;
    Ok(parsed.tvc_app_proof)
}

fn release_for(testkit: &Testkit, info: &ServiceInfo) -> Result<SignedReleasePolicy, TvcError> {
    if info.version != API_VERSION
        || info.network != Network::Devnet
        || info.release_id != testkit.release_id
        || info.quorum_key_id != testkit.quorum_key_id
        || info.quorum_key_epoch != 1
        || info.proof_type != SERVICE_PROOF_TYPE
        || info.security_domain_id != sha256(testkit.security_domain_label.as_bytes())
        || info.manifest_digest != sha256(testkit.manifest_label.as_bytes())
        || info.executable_digest != sha256(testkit.executable_label.as_bytes())
        || info.quorum_public_key != decode_lower_hex(&testkit.quorum_public_key)?
        || info.supported_operations != testkit.operations
    {
        return Err(TvcError::new(ErrorCode::DiscoveryUntrusted));
    }
    Ok(SignedReleasePolicy {
        policy: ReleasePolicy {
            version: API_VERSION,
            network: info.network,
            security_domain_id: info.security_domain_id,
            namespace: "local".into(),
            manifest_set: local_manifest_set(),
            minimum_manifest_nonce: 0,
            allowed_qos_identity_pcrs: vec![IdentityPcrs {
                pcr0: [0; SHA384_LEN],
                pcr1: [0; SHA384_LEN],
                pcr2: [0; SHA384_LEN],
                pcr3: [0; SHA384_LEN],
            }],
            quorum_key_id: info.quorum_key_id.clone(),
            quorum_key_epoch: info.quorum_key_epoch,
            quorum_public_key: info.quorum_public_key.clone(),
            allowed_operations: info.supported_operations.clone(),
            max_encrypted_request_bytes: u32::try_from(info.max_encrypted_request_bytes)
                .map_err(|_| TvcError::new(ErrorCode::DiscoveryUntrusted))?,
            max_encrypted_response_bytes: u32::try_from(info.max_encrypted_response_bytes)
                .map_err(|_| TvcError::new(ErrorCode::DiscoveryUntrusted))?,
            turnkey_trust_root_id: "local-unattested".into(),
            valid_from_ms: 0,
            expires_at_ms: u64::MAX,
            revocation_epoch: 0,
        },
        authority_set_id: "local".into(),
        signatures: Vec::new(),
    })
}

fn local_manifest_set() -> ManifestSetPolicy {
    const GENERATOR: [u8; SEC1_UNCOMPRESSED_LEN] = [
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ];
    ManifestSetPolicy {
        threshold: 1,
        members: vec![ManifestSetMember {
            alias: "local".into(),
            public_key: [GENERATOR, GENERATOR].concat(),
        }],
    }
}
