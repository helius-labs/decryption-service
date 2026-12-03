//! End-to-end loopback UTXO decryption and replay test (INV-05, INV-13, INV-18).

#[path = "common/mod.rs"]
mod support;

use support::{one_utxo, replay, Key, Tape};

use spr_decryption_client::{OperationsClient, ReqwestTransport};

#[test]
fn opens_one_utxo_for_its_owner() {
    let Ok(endpoint) = std::env::var("DECRYPTION_SERVICE_LOCAL_ENDPOINT") else {
        return;
    };
    let tape = Tape::new(ReqwestTransport::new().expect("client"));
    let client = OperationsClient::connect_local(endpoint.as_str(), &tape).expect("loopback");
    let owner = Key::from_seed(7);
    let other = Key::from_seed(8);
    let mut keys = client.keys(&owner).expect("keys");
    let (utxo, plaintext) = one_utxo(&keys.address());
    let opened = keys.decrypt(std::slice::from_ref(&utxo)).expect("decrypt");
    assert_eq!(opened, vec![plaintext.clone()]);

    let decrypt = tape
        .posts()
        .into_iter()
        .rfind(|post| post.url.ends_with("/v1/decryption/operations"))
        .expect("decrypt request");
    replay(&tape, &decrypt, None);

    let mut other_keys = client.keys(&other).expect("other keys");
    let wrong = other_keys
        .decrypt(std::slice::from_ref(&utxo))
        .expect("other owner");
    assert_ne!(wrong, vec![plaintext]);
}
