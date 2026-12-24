//! The owner exports its seed and opens a UTXO without the service.
//!
//! An export cannot be revoked. Whoever holds the seed reads every UTXO sent to the address.

use decryption_service_rust_example::{hosted_client, owner, send};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let utxos = send(&client, owner.pubkey(), &[b"ten usdc"]);
    let seed = client.export_user_seed(&owner).expect("export");
    let utxo = &utxos[0];
    let plaintext =
        seed.utxo_key(&utxo.tag, &utxo.salt)
            .decrypt(&utxo.ciphertext, &utxo.salt, utxo.slot_index);
    assert_eq!(plaintext, b"ten usdc");
    println!(
        "ok plaintext={}",
        std::str::from_utf8(&plaintext).expect("utf-8")
    );
}
