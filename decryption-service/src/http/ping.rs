//! Operator liveness challenge endpoint (`POST /v1/ping`).

use axum::body::Body;
use axum::http::Response;
use axum::response::IntoResponse;
use spr_decryption_wire::constants::{API_VERSION, TVC_APP_PROOF_SCHEME, TVC_QOS_PING_PROOF_TYPE};
use spr_decryption_wire::encoding::{is_rfc8785, jcs_serialize};
use spr_decryption_wire::types::{
    parse_qos_ping_challenge, parse_qos_ping_request, AppProof, QosPingResponse,
};

use crate::enclave::Service;
use crate::error::PublicError;
use crate::http::response;
use crate::ops::envelope::sign_ephemeral_low_s;

pub(crate) const MAX_PING_BODY_BYTES: usize = 4_096;

pub(crate) fn handle(service: &Service, body: &[u8]) -> Response<Body> {
    let invalid = || PublicError::InvalidRequest.into_response();
    let Ok(body) = std::str::from_utf8(body) else {
        return invalid();
    };
    let Ok(request) = parse_qos_ping_request(body) else {
        return invalid();
    };
    if request.version != API_VERSION {
        return invalid();
    }
    let Ok(plaintext) = service.quorum.decrypt(&request.encrypted_challenge) else {
        return invalid();
    };
    let Ok(proof_payload) = std::str::from_utf8(&plaintext) else {
        return invalid();
    };
    let Ok(challenge) = parse_qos_ping_challenge(proof_payload) else {
        return invalid();
    };
    if challenge.version != API_VERSION
        || challenge.r#type != TVC_QOS_PING_PROOF_TYPE
        || !is_rfc8785(proof_payload)
    {
        return invalid();
    }

    let Ok(signature) = sign_ephemeral_low_s(&service.ephemeral, proof_payload.as_bytes()) else {
        return PublicError::Unavailable.into_response();
    };
    let payload = QosPingResponse {
        version: API_VERSION,
        tvc_app_proof: AppProof {
            scheme: TVC_APP_PROOF_SCHEME.to_owned(),
            public_key: service.ephemeral.public_key().to_bytes(),
            proof_payload: proof_payload.to_owned(),
            signature,
        },
    };
    match jcs_serialize(&payload) {
        Ok(body) => response::ok(body),
        Err(_) => PublicError::Unavailable.into_response(),
    }
}
