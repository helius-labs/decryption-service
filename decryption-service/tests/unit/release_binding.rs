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

    let edits: [fn(&mut ServiceRequest); 3] = [
        |r| r.version = API_VERSION + 1,
        |r| r.quorum_key_id.push('x'),
        |r| r.quorum_key_epoch = 2,
    ];
    let digest = service_request_digest(&base).unwrap();
    for edit in edits {
        let mut request = base.clone();
        edit(&mut request);
        // The digest a signer approves covers the field too.
        assert_ne!(service_request_digest(&request).unwrap(), digest);
        refused(&service, &request);
    }

    let outer = envelope(&service, &base);
    assert!(execute(&service, jcs_serialize(&outer).unwrap().as_bytes()).is_ok());
    let outer_edits: [fn(&mut EncryptedRequest); 3] = [
        |e| e.version = API_VERSION + 1,
        |e| e.quorum_key_id.push('x'),
        |e| e.quorum_key_epoch = 2,
    ];
    for edit in outer_edits {
        let mut changed = outer.clone();
        edit(&mut changed);
        assert_eq!(
            execute(&service, jcs_serialize(&changed).unwrap().as_bytes()).unwrap_err(),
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
