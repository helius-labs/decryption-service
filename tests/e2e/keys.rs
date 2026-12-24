//! Where the test gets decryption-service keys: the deployed enclave, or a stand-in for a local
//! network, which has none.

use anyhow::{Context, Result};
use spr_client::ClientError as SprError;
use spr_decryption_client::{
    ClientError, OperationsClient, OwnerSigner, Recipient, RecipientKey, SendKeys, Transport,
    UserSeed, Utxo,
};
use spr_decryption_wire::keys::hkdf_sha3_512;
use spr_keypair::{random_salt, NullifierKey};

/// Plaintexts in order, and the owner's nullifier secret.
pub type Opened = (Vec<Vec<u8>>, NullifierKey);

pub trait KeyService {
    fn encryption_keys(&self, recipient: Recipient) -> Result<SendKeys>;
    fn decrypt(&self, owner: &dyn OwnerSigner, utxos: &[Utxo]) -> Result<Opened>;
    fn export(&self, owner: &dyn OwnerSigner) -> Result<UserSeed>;
}

impl<T: Transport> KeyService for OperationsClient<T> {
    fn encryption_keys(&self, recipient: Recipient) -> Result<SendKeys> {
        OperationsClient::encryption_keys(self, &[recipient]).context("EncryptionKeys")
    }

    fn decrypt(&self, owner: &dyn OwnerSigner, utxos: &[Utxo]) -> Result<Opened> {
        let mut keys = self.keys(owner);
        let plaintexts = keys.decrypt(utxos).context("Decrypt")?;
        let secret = keys.nullifier_secret().context("nullifier secret")?;
        Ok((plaintexts, NullifierKey::from_secret(secret)))
    }

    fn export(&self, owner: &dyn OwnerSigner) -> Result<UserSeed> {
        self.export_user_seed(owner).context("Export")
    }
}

/// Derives with the enclave's own `spr-decryption-wire` code, from a seed anyone can read. It
/// checks no signature and proves nothing about the enclave: it stands in for it so the SPR half
/// of the flow runs without a deployment.
pub struct LocalKeys;

impl LocalKeys {
    fn user_seed(&self, address: &[u8; 32]) -> UserSeed {
        UserSeed::from_bytes(&hkdf_sha3_512(b"local network seed", &[address]))
    }
}

impl KeyService for LocalKeys {
    fn encryption_keys(&self, recipient: Recipient) -> Result<SendKeys> {
        let salt = random_salt();
        let seed = self.user_seed(&recipient.address);
        Ok(SendKeys {
            salt,
            keys: vec![RecipientKey {
                utxo_key: seed.utxo_key(&recipient.tag, &salt),
                nullifier_public_key: NullifierKey::from_secret(*seed.nullifier_secret())
                    .pubkey()
                    .map_err(SprError::from)?,
            }],
        })
    }

    fn decrypt(&self, owner: &dyn OwnerSigner, utxos: &[Utxo]) -> Result<Opened> {
        let seed = self.user_seed(&owner.pubkey());
        let plaintexts = utxos
            .iter()
            .map(|utxo| {
                seed.utxo_key(&utxo.tag, &utxo.salt).decrypt(
                    &utxo.ciphertext,
                    &utxo.salt,
                    utxo.slot_index,
                )
            })
            .collect();
        Ok((
            plaintexts,
            NullifierKey::from_secret(*seed.nullifier_secret()),
        ))
    }

    fn export(&self, owner: &dyn OwnerSigner) -> Result<UserSeed> {
        Ok(self.user_seed(&owner.pubkey()))
    }
}

/// A Solana keypair as the decryption client's signer.
pub struct Owner(ed25519_dalek::SigningKey);

impl Owner {
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(secret))
    }
}

impl OwnerSigner for Owner {
    fn pubkey(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; 64], ClientError> {
        Ok(ed25519_dalek::Signer::sign(&self.0, message).to_bytes())
    }
}
