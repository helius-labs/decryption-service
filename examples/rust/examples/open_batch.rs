//! The owner opens two UTXOs in one decrypt. The plaintexts stay in order.

use decryption_service_rust_example::{hosted_client, owner, utxo_for};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let mut keys = client.keys(&owner).expect("keys");
    let first = b"ten usdc".to_vec();
    let second = b"two sol".to_vec();
    let utxos = [
        utxo_for(&keys.address(), &first, 0),
        utxo_for(&keys.address(), &second, 1),
    ];
    let opened = keys.decrypt(&utxos).expect("decrypt");
    assert_eq!(opened, vec![first, second]);
    println!(
        "ok plaintexts={},{}",
        std::str::from_utf8(&opened[0]).expect("utf-8"),
        std::str::from_utf8(&opened[1]).expect("utf-8")
    );
}
