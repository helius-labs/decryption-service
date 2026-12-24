//! The owner opens one UTXO sent to its Solana address.

use decryption_service_rust_example::{hosted_client, owner, send};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let mut keys = client.keys(&owner);
    let plaintext = b"ten usdc".to_vec();
    let utxos = send(&client, owner.pubkey(), &[&plaintext]);
    let opened = keys.decrypt(&utxos).expect("decrypt");
    assert_eq!(opened, vec![plaintext]);
    println!(
        "ok plaintext={}",
        std::str::from_utf8(&opened[0]).expect("utf-8")
    );
}
