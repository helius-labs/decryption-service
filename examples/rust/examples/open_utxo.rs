//! The owner opens one UTXO encrypted to the service address.

use decryption_service_rust_example::{hosted_client, owner, utxo_for};

fn main() {
    let client = hosted_client();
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
