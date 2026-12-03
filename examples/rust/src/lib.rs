//! Shared loopback setup for the decryption-client examples.

use ed25519_dalek::{Signer, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use spr_decryption_client::{ClientError, DecryptionClient, OwnerSigner, ReqwestTransport, Utxo};
use spr_decryption_wire::DecryptLabel;
use spr_keypair::{random_salt, ShieldedAddress, ViewingKey};

const DEMO_OWNER_SEED_BYTE: u8 = 7;

pub struct Key(ed25519_dalek::SigningKey);

impl Key {
    pub fn pubkey(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.0.verifying_key().to_bytes()
    }
}

impl OwnerSigner for Key {
    fn pubkey(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        Key::pubkey(self)
    }

    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], ClientError> {
        Ok(self.0.sign(message).to_bytes())
    }
}

/// The loopback enclave from `DECRYPTION_SERVICE_LOCAL_ENDPOINT`.
pub fn local_client() -> DecryptionClient<ReqwestTransport, ()> {
    let Ok(endpoint) = std::env::var("DECRYPTION_SERVICE_LOCAL_ENDPOINT") else {
        eprintln!("Set DECRYPTION_SERVICE_LOCAL_ENDPOINT to the loopback enclave.");
        std::process::exit(1);
    };
    DecryptionClient::connect_local(endpoint, ReqwestTransport::new().expect("client"))
        .expect("loopback")
}

/// A local owner. The same seed keeps the examples easy to compare.
pub fn owner() -> Key {
    Key(ed25519_dalek::SigningKey::from_bytes(
        &[DEMO_OWNER_SEED_BYTE; PUBLIC_KEY_LENGTH],
    ))
}

/// One transfer UTXO encrypted to `address`.
pub fn utxo_for(address: &ShieldedAddress, plaintext: &[u8], slot: u32) -> Utxo {
    let sender = ViewingKey::new();
    let salt = random_salt();
    Utxo {
        ciphertext: sender
            .encrypt_slot(&address.viewing_pubkey, plaintext, salt, slot)
            .expect("encrypt"),
        ephemeral_viewing_public_key: *sender.pubkey().as_bytes(),
        salt: salt.to_vec(),
        slot_index: u64::from(slot),
        label: DecryptLabel::Transfer,
    }
}
