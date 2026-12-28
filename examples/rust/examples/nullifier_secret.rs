//! A spend that has not opened UTXOs fetches the nullifier secrets once, one per seed version.

use decryption_service_rust_example::{hosted_client, owner};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let mut keys = client.keys(&owner);
    let secrets = keys.nullifier_secrets().expect("nullifier secrets");
    println!("ok seed_version={}", secrets[0].seed_version);
}
