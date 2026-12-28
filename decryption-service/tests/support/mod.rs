//! What tests of an application here share: a release, HTTP helpers, and a client's half of the envelope.

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt as _, Full};
use qos_nsm::types::{NsmErrorCode, NsmRequest, NsmResponse};
use qos_nsm::{nitro, NsmProvider};
use qos_p256::{P256Pair, P256Public};
use serde_json::value::RawValue;
use spr_decryption_wire::crypto::{result_digest, verify_p256_message};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::frame::{FrameDomain, FrameSecretKey};
use spr_decryption_wire::protocol::{
    encode_ed25519_signature, EncryptedRequest, EncryptedResponse, Network, OperationProofPayload,
};
use zeroize::Zeroizing;

use crate::enclave::clock::{NsmClock, NSM_MAX_STALENESS};
use crate::enclave::{Attested, Service};
use crate::http::handle_request;
use crate::http::limits::{ConcurrencyLimits, InFlightLimiter};
use crate::http::response::ResponseBody;
use crate::ops::{envelope, keys};
use crate::Release;

pub type TestBody = Full<Bytes>;

pub fn empty_body() -> TestBody {
    Full::new(Bytes::new())
}

pub fn bytes_body(body: impl Into<Bytes>) -> TestBody {
    Full::new(body.into())
}

pub async fn send(service: &Arc<Service>, request: Request<TestBody>) -> Response<ResponseBody> {
    handle_request(Arc::clone(service), request).await
}

pub fn release() -> Release {
    Release {
        network: Network::Devnet,
        security_domain_id: [0x11; 32],
        release_id: "release-test".to_owned(),
        request_key_hash: None,
    }
}

/// An NSM that answers clock queries with the system time and attests nothing.
struct SystemNsm;

impl NsmProvider for SystemNsm {
    fn nsm_process_request(&self, _: NsmRequest) -> NsmResponse {
        NsmResponse::Error(NsmErrorCode::InternalError)
    }

    fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        Ok(now.as_millis() as u64)
    }
}

/// A service with no Boot Proof, whose clock is anchored to the system time.
pub fn unattested_service(release: Release, ephemeral: P256Pair, quorum: P256Pair) -> Service {
    let now_ms = SystemNsm.timestamp_ms().unwrap();
    let clock = NsmClock::new(
        Arc::new(SystemNsm),
        now_ms,
        Instant::now(),
        NSM_MAX_STALENESS,
    );
    let service_seed = keys::service_seed(&quorum);
    Service {
        request_key: keys::request_key(&service_seed),
        service_seed,
        release,
        ephemeral,
        attested: None,
        attestation_timestamp_ms: 0,
        clock: Arc::new(clock.unwrap()),
        limits: InFlightLimiter::new(ConcurrencyLimits::default()),
    }
}

/// `service` with `null` standing in for the Boot Proof.
pub fn with_boot_proof(service: Service) -> Service {
    attested_by(service, "null")
}

pub fn attested_by(mut service: Service, boot_proof: &str) -> Service {
    let boot_proof = RawValue::from_string(boot_proof.to_owned()).unwrap();
    let request_key_answer = envelope::request_key_answer(
        &service.ephemeral,
        service.attestation_timestamp_ms,
        &service.request_key.public_key(),
        &boot_proof,
    )
    .unwrap();
    service.attested = Some(Arc::new(Attested {
        boot_proof,
        request_key_answer,
    }));
    service
}

pub fn service(release: Release, ephemeral: P256Pair, quorum: P256Pair) -> Service {
    with_boot_proof(unattested_service(release, ephemeral, quorum))
}

/// `plaintext` encrypted to the running request key, as a client sends it.
pub fn encrypt_request(service: &Service, plaintext: &str) -> EncryptedRequest {
    EncryptedRequest {
        ciphertext: service
            .request_key
            .public_key()
            .seal(FrameDomain::Request, plaintext.as_bytes())
            .expect("encrypt"),
    }
}

/// Opens an answer as a client does: checks the App Proof, then decrypts.
pub fn open_response(
    expected_ephemeral: &[u8],
    response: &str,
    response_secret: &[u8; 32],
) -> (OperationProofPayload, Zeroizing<Vec<u8>>) {
    let response: EncryptedResponse = parse_strict_json(response).expect("response");
    let proof = response.tvc_app_proof;
    assert_eq!(proof.public_key, expected_ephemeral);
    let ephemeral = P256Public::from_bytes(&proof.public_key).expect("ephemeral key");
    verify_p256_message(
        &ephemeral.signing_public_key_bytes(),
        proof.proof_payload.as_bytes(),
        &proof.signature,
    )
    .expect("app proof signature");
    let payload: OperationProofPayload =
        parse_strict_json(&proof.proof_payload).expect("proof payload");
    assert_eq!(
        payload.result_digest,
        result_digest(&response.encrypted_result)
    );
    let plaintext = response_key(response_secret)
        .open(FrameDomain::Response, &response.encrypted_result)
        .expect("result");
    (payload, plaintext)
}

pub fn response_key(secret: &[u8; 32]) -> FrameSecretKey {
    FrameSecretKey::from_seed(&[*secret, *secret].concat().try_into().unwrap())
}

/// `owner`'s signature over `message`, behind its scheme byte.
pub fn sign(owner: &ed25519_dalek::SigningKey, message: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    encode_ed25519_signature(&owner.sign(message).to_bytes())
}

pub async fn body(response: Response<ResponseBody>) -> String {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}
