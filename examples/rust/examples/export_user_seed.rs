//! The owner exports its seeds and opens a UTXO without the service.
//!
//! An export cannot be revoked. Whoever holds a seed reads every UTXO encrypted to the address
//! under its version.

use decryption_service_rust_example::{hosted_client, owner, send};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let utxos = send(&client, owner.pubkey(), &[b"ten usdc"]);
    let seeds = client.export_user_seeds(&owner).expect("export");
    let utxo = &utxos[0];
    let seed = seeds
        .iter()
        .find(|seed| seed.seed_version == utxo.salt[0])
        .expect("seed version");
    let plaintext =
        seed.utxo_key(&utxo.tag, &utxo.salt)
            .decrypt(&utxo.ciphertext, &utxo.salt, utxo.slot_index);
    assert_eq!(plaintext, b"ten usdc");
    println!(
        "ok plaintext={}",
        std::str::from_utf8(&plaintext).expect("utf-8")
    );
}
