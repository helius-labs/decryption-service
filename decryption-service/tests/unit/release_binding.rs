//! Enclave Quorum-key replica consistency and request binding tests (INV-03, INV-04, INV-08).

use super::*;

#[test]
fn replicas_under_the_same_quorum_key_derive_the_same_keys() {
    let owner = recipient_signer();
    let keys = service_keys(&service(), &owner);
    assert_eq!(service_keys(&service(), &owner), keys);
    assert_ne!(service_keys(&service_with_quorum_seed(2), &owner), keys);
}

#[test]
fn a_request_is_bound_to_the_quorum_key() {
    let service = service();
    let base = public_keys(&service, &recipient_signer());
    assert!(call(&service, &base).is_ok());

    // The signed request names its version, and the digest a signer approves covers it.
    let mut other_version = base.clone();
    other_version.version = API_VERSION + 1;
    assert_ne!(
        service_request_digest(&other_version).unwrap(),
        service_request_digest(&base).unwrap()
    );
    refused(&service, &other_version);

    // A request sealed to another Quorum key does not open.
    let other = service_with_quorum_seed(2);
    let sealed_elsewhere = envelope(&other, &base);
    assert_eq!(
        execute(
            &service,
            jcs_serialize(&sealed_elsewhere).unwrap().as_bytes()
        )
        .unwrap_err(),
        OperationError::Invalid
    );

    // The envelope carries the ciphertext and nothing else, including the fields it once had.
    for removed in ["version", "quorum_key_id", "quorum_key_epoch"] {
        let mut old = serde_json::to_value(envelope(&service, &base)).unwrap();
        old[removed] = serde_json::json!("1");
        assert_eq!(
            execute(&service, jcs_serialize(&old).unwrap().as_bytes()).unwrap_err(),
            OperationError::Invalid
        );
    }

    let mut unknown = serde_json::to_value(envelope(&service, &base)).unwrap();
    unknown["unknown"] = serde_json::Value::Null;
    for body in [jcs_serialize(&unknown).unwrap(), "{}".to_owned()] {
        assert_eq!(
            execute(&service, body.as_bytes()).unwrap_err(),
            OperationError::Invalid
        );
    }
}

#[tokio::test]
async fn the_router_serves_operations() {
    let service = std::sync::Arc::new(testing::with_boot_proof(service()));
    let request = public_keys(&service, &recipient_signer());
    let body = jcs_serialize(&envelope(&service, &request)).unwrap();
    let response = testing::send(
        &service,
        Request::post("/v1/decryption/operations")
            .header(CONTENT_TYPE, "application/json")
            .body(testing::bytes_body(body))
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let parsed: serde_json::Value = parse_strict_json(&testing::body(response).await).unwrap();
    let response_json = serde_json::to_string(&parsed["response"]).unwrap();
    let result = open(&service, &request, &response_json);
    assert!(matches!(result, ServiceResult::PublicKeys { .. }));
}
