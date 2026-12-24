//! Shared devnet setup for the decryption-client examples.
//!
//! Set `SPR_E2E_ENDPOINT` and `HELIUS_API_KEY` or `API_KEY`. The client verifies
//! the endpoint against the devnet trust compiled into it.

use ed25519_dalek::{Signer, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use spr_decryption_client::{
    ClientError, Network, OperationsClient, OwnerSigner, Recipient, ReqwestTransport, Utxo,
};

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

/// A deterministic owner key so repeated example runs use the same address.
pub fn owner() -> Key {
    Key(ed25519_dalek::SigningKey::from_bytes(
        &[DEMO_OWNER_SEED_BYTE; PUBLIC_KEY_LENGTH],
    ))
}

/// The UTXOs of one transaction to `address`, one per plaintext, encrypted as a sender does.
pub fn send(
    client: &OperationsClient<ReqwestTransport>,
    address: [u8; PUBLIC_KEY_LENGTH],
    plaintexts: &[&[u8]],
) -> Vec<Utxo> {
    // A real sender uses its own owner tag, or an anonymous output's view tag.
    let recipient = Recipient {
        address,
        tag: [1; 32],
    };
    let issued = client
        .encryption_keys(&[recipient])
        .expect("encryption keys");
    (0..)
        .zip(plaintexts)
        .map(|(slot_index, plaintext)| Utxo {
            ciphertext: issued.keys[0]
                .utxo_key
                .encrypt(plaintext, &issued.salt, slot_index),
            tag: recipient.tag,
            salt: issued.salt,
            slot_index,
        })
        .collect()
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        eprintln!("Set {name}");
        std::process::exit(1);
    })
}
