//! Release verification subprocess timeout, reaping, and output-cap tests (INV-21).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use serde_json::Value;
use spr_decryption_wire::encoding::{decode_lower_hex, encode_lower_hex};

use crate::tools::{
    capture_check, tvc_non_interactive, tvc_non_interactive_json, wait_for_check, Credentials,
};

#[test]
fn tvc_non_interactive_places_flag_before_subcommand_and_option_values() {
    let mut cmd = tvc_non_interactive(&["deploy", "create", "--config-file"]);
    cmd.arg("/tmp/descriptor.json");
    assert_eq!(cmd.get_program(), "tvc");
    assert!(cmd.get_args().eq([
        "--non-interactive",
        "deploy",
        "create",
        "--config-file",
        "/tmp/descriptor.json",
    ]));

    let mut json_cmd = tvc_non_interactive_json(&["deploy", "create", "--config-file"]);
    json_cmd.arg("/tmp/descriptor.json");
    assert_eq!(json_cmd.get_program(), "tvc");
    assert!(json_cmd.get_args().eq([
        "--non-interactive",
        "--message-format",
        "json",
        "deploy",
        "create",
        "--config-file",
        "/tmp/descriptor.json",
    ]));
}

#[test]
fn a_timed_out_release_check_is_killed_and_reaped() {
    let mut child = Command::new("sh")
        .args(["-c", "exec sleep 60"])
        .spawn()
        .unwrap();
    let error = wait_for_check(&mut child, Duration::from_millis(20)).unwrap_err();
    assert!(error.to_string().contains("release check timed out"));
    assert!(!child.try_wait().unwrap().unwrap().success());
}

#[test]
fn release_check_capture_rejects_excess_output() {
    let error =
        capture_check(Command::new("head").args(["-c", "4194305", "/dev/zero"])).unwrap_err();
    assert!(error
        .to_string()
        .contains("release check output exceeds 4 MiB"));
}

#[test]
fn turnkey_deployment_query_stamps_p256_der_signature_and_rejects_bad_keys_or_redirects() {
    let secret = [0x11u8; 32];
    let signing = SigningKey::from_slice(&secret).unwrap();
    let pub_hex = encode_lower_hex(signing.verifying_key().to_encoded_point(true).as_bytes());
    let priv_hex = encode_lower_hex(&secret);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_pub = pub_hex.clone();
    let verifying: VerifyingKey = *signing.verifying_key();
    let server = thread::spawn(move || {
        // Request 1: valid deployment response
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        let (head, body) = req.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("POST /public/v1/query/get_tvc_deployment HTTP/1.1"));
        let stamp_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("x-stamp:"))
            .unwrap();
        let stamp_b64 = stamp_line.split_once(':').unwrap().1.trim();
        let stamp: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(stamp_b64).unwrap()).unwrap();
        assert_eq!(stamp["publicKey"], expected_pub);
        assert_eq!(stamp["scheme"], "SIGNATURE_SCHEME_TK_API_P256");
        let der = decode_lower_hex(stamp["signature"].as_str().unwrap()).unwrap();
        let sig = DerSignature::from_bytes(&der).unwrap();
        verifying.verify(body.as_bytes(), &sig).unwrap();
        let parsed_body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed_body["organizationId"], "org-1");
        assert_eq!(parsed_body["deploymentId"], "dep-123");

        let reply = r#"{"tvcDeployment":{"id":"dep-123"}}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            reply.len(),
            reply
        )
        .unwrap();

        // Request 2: redirect must be rejected without following
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.read(&mut buf).unwrap();
        write!(
            stream,
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    });

    let creds = Credentials::with_endpoint(
        "org-1".into(),
        format!("http://{addr}"),
        pub_hex.clone(),
        priv_hex.clone(),
    );
    let deployment: Value = creds.get_tvc_deployment("dep-123").unwrap();
    assert_eq!(deployment["id"], "dep-123");

    // Redirect rejected
    assert!(creds.get_tvc_deployment::<Value>("dep-123").is_err());
    server.join().unwrap();

    // Mismatched public/private key rejected before any network call
    let bad_creds = Credentials::with_endpoint(
        "org-1".into(),
        format!("http://{addr}"),
        "02".to_owned() + &"ff".repeat(32),
        priv_hex,
    );
    assert!(bad_creds
        .get_tvc_deployment::<Value>("dep-123")
        .unwrap_err()
        .to_string()
        .contains("public key does not match"));
}
