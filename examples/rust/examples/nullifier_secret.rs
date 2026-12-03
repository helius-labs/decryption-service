//! A spend that has not opened UTXOs fetches the nullifier secret once.

use decryption_service_rust_example::{hosted_client, owner};

fn main() {
    let client = hosted_client();
    let owner = owner();
    let mut keys = client.keys(&owner).expect("keys");
    let secret = keys.nullifier_secret().expect("nullifier secret");
    println!("ok nullifier_secret_len={}", secret.len());
}
