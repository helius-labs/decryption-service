//! Opens one UTXO at a deployed endpoint.
//!
//! Set `SPR_E2E_ENDPOINT`, `HELIUS_API_KEY` or `API_KEY`, and
//! `SPR_E2E_RELEASE_PIN` to the signed release JSON.

use decryption_service_rust_example::{owner, utxo_for};
use serde::Deserialize;
use spr_decryption_client::{OperationsClient, OperationsConfig, ReqwestTransport};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::release::PinnedReleaseAuthorities;
use spr_decryption_wire::SignedReleasePolicy;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pin {
    release_policy: SignedReleasePolicy,
    release_authorities: PinnedReleaseAuthorities,
}

fn main() {
    let endpoint = env("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .unwrap_or_else(|_| env("HELIUS_API_KEY"));
    let pin: Pin =
        parse_strict_json(&std::fs::read_to_string(env("SPR_E2E_RELEASE_PIN")).expect("pin file"))
            .expect("pin");
    let client = OperationsClient::connect(
        pin.release_policy.policy.network,
        OperationsConfig::new(endpoint, api_key),
        pin.release_policy,
        pin.release_authorities,
        ReqwestTransport::new().expect("client"),
    )
    .expect("session");
    let owner = owner();
    let mut keys = client.keys(&owner).expect("keys");
    let plaintext = b"ten usdc".to_vec();
    let utxo = utxo_for(&keys.address(), &plaintext, 0);
    let opened = keys.decrypt(std::slice::from_ref(&utxo)).expect("decrypt");
    assert_eq!(opened, vec![plaintext]);
    println!(
        "ok plaintext={}",
        std::str::from_utf8(&opened[0]).expect("utf-8")
    );
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        eprintln!("Set {name}");
        std::process::exit(1);
    })
}
