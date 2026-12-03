//! The address a sender pays before the owner registers a shielded wallet.

use decryption_service_rust_example::{hosted_client, owner};
use spr_decryption_wire::encoding::encode_lower_hex;

fn main() {
    let client = hosted_client();
    let owner = owner();
    let address = client.address(&owner.pubkey()).expect("address");
    println!(
        "ok viewing_public_key={}",
        encode_lower_hex(address.viewing_pubkey.as_bytes())
    );
}
