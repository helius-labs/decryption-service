//! Shared devnet setup for the decryption-client examples.
//!
//! Set `SPR_E2E_ENDPOINT`, `HELIUS_API_KEY` or `API_KEY`, and
//! `SPR_E2E_RELEASE_PIN` to a signed release pin JSON file.

use ed25519_dalek::{Signer, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use serde::Deserialize;
use spr_decryption_client::{
    ClientError, OperationsClient, OperationsConfig, OwnerSigner, ReqwestTransport, Utxo,
};
use spr_decryption_wire::encoding::parse_strict_json;
use spr_decryption_wire::policy::PinnedReleaseAuthorities;
use spr_decryption_wire::policy::SignedReleasePolicy;
use spr_decryption_wire::protocol::DecryptLabel;
use spr_keypair::{random_salt, ShieldedAddress, ViewingKey};

const DEMO_OWNER_SEED_BYTE: u8 = 7;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Pin {
    release_policy: SignedReleasePolicy,
    release_authorities: PinnedReleaseAuthorities,
}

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

/// Connects to a hosted devnet endpoint using `SPR_E2E_ENDPOINT`, `HELIUS_API_KEY`
/// (or `API_KEY`), and `SPR_E2E_RELEASE_PIN`.
pub fn hosted_client() -> OperationsClient<ReqwestTransport> {
    let endpoint = env("SPR_E2E_ENDPOINT");
    let api_key = std::env::var("HELIUS_API_KEY")
        .or_else(|_| std::env::var("API_KEY"))
        .unwrap_or_else(|_| env("HELIUS_API_KEY"));
    let pin: Pin =
        parse_strict_json(&std::fs::read_to_string(env("SPR_E2E_RELEASE_PIN")).expect("pin file"))
            .expect("pin");
    OperationsClient::connect(
        pin.release_policy.policy.network,
        OperationsConfig::new(endpoint, api_key),
        pin.release_policy,
        pin.release_authorities,
        ReqwestTransport::new().expect("client"),
    )
    .expect("session")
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
