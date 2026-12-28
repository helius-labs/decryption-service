//! The owner opens two UTXOs in one decrypt. The plaintexts stay in order.

use decryption_service_rust_example::{hosted_client, owner, send};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let mut keys = client.keys(&owner);
    let first = b"ten usdc".to_vec();
    let second = b"two sol".to_vec();
    let utxos = send(&client, owner.pubkey(), &[&first, &second]);
    let opened = keys.decrypt(&utxos).expect("decrypt");
    assert_eq!(opened, vec![first, second]);
    println!(
        "ok plaintexts={},{}",
        std::str::from_utf8(&opened[0]).expect("utf-8"),
        std::str::from_utf8(&opened[1]).expect("utf-8")
    );
}
