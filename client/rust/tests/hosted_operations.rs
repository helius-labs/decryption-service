//! Live hosted operations end-to-end test, ignored without SPR_E2E_* env vars (INV-13, INV-18, INV-28).

#[path = "common/mod.rs"]
mod support;

use serde::Deserialize;
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::release::PinnedReleaseAuthorities;
use spr_decryption_wire::SignedReleasePolicy;

use spr_decryption_client::{OperationsClient, OperationsConfig, ReqwestTransport};

use support::{one_utxo, replay, Key, Tape};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pin {
    release_policy: SignedReleasePolicy,
    release_authorities: PinnedReleaseAuthorities,
}

#[test]
#[ignore = "needs SPR_E2E_ENDPOINT, an API key, and SPR_E2E_RELEASE_PIN"]
fn operations_open_one_utxo() {
    let endpoint = std::env::var("SPR_E2E_ENDPOINT").expect("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .expect("HELIUS_API_KEY or API_KEY");
    let pin_path = std::env::var("SPR_E2E_RELEASE_PIN").expect("SPR_E2E_RELEASE_PIN");
    let pin: Pin =
        parse_strict_json(&std::fs::read_to_string(pin_path).expect("pin file")).expect("pin");
    let network = pin.release_policy.policy.network;
    let tape = Tape::new(ReqwestTransport::new().expect("client"));
    let client = OperationsClient::connect(
        network,
        OperationsConfig::new(endpoint, api_key.clone()),
        pin.release_policy,
        pin.release_authorities,
        &tape,
    )
    .expect("session");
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
    replay(&tape, &decrypt, Some(&api_key));

    let mut other_keys = client.keys(&other).expect("other keys");
    let wrong = other_keys
        .decrypt(std::slice::from_ref(&utxo))
        .expect("other owner");
    assert_ne!(wrong, vec![plaintext]);
}
