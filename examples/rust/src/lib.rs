//! Shared devnet setup for the decryption-client examples.
//!
//! Set `SPR_E2E_ENDPOINT` and `HELIUS_API_KEY` or `API_KEY`. The client verifies
//! the endpoint against the devnet trust compiled into it.

use ed25519_dalek::{Signer, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use spr_decryption_client::{
    ClientError, Network, OperationsClient, OwnerSigner, ReqwestTransport, Utxo,
};
use spr_decryption_wire::protocol::DecryptLabel;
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

/// A client for the hosted devnet endpoint in `SPR_E2E_ENDPOINT`, with `HELIUS_API_KEY`
/// (or `API_KEY`).
pub fn hosted_client() -> OperationsClient<ReqwestTransport> {
    let endpoint = env("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .unwrap_or_else(|_| env("HELIUS_API_KEY"));
    OperationsClient::connect(
        Network::Devnet,
        endpoint,
        api_key,
        ReqwestTransport::new().expect("client"),
    )
    .expect("devnet trust")
}

/// A deterministic owner key so repeated example runs derive the same service address.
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

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        eprintln!("Set {name}");
        std::process::exit(1);
    })
}
