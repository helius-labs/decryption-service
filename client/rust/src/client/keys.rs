//! Owner/grantee key handle (`ServiceKeys`), note input (`Note`), and view grants (`SignViewGrant`).
//!
//! `keys` fetches the public keys only. The first `Decrypt` returns both the
//! plaintexts and the nullifier secret; requesting the secret before opening
//! any note sends one empty `Decrypt`.

use hkdf::Hkdf;
use sha2::Sha256;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::decryption_service::{
    accept_view_grant_window, view_grant_digest, view_grant_message, DecryptedOutputs, ViewGrant,
    ADDRESS_LEN, ED25519_SIGNATURE_LEN, NULLIFIER_SECRET_LEN, X25519_PUBLIC_KEY_LEN,
};
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::types::{DecryptItem, DecryptLabel, KdfMode, Network, ReleasePolicy};
use spr_keypair::ShieldedAddress;
use zeroize::{Zeroize, Zeroizing};

use super::exchange::{decrypt_items_with, ExchangeBackend};
use crate::{ClientError, OwnerSigner};

const TX_KEY_LABEL: &[u8] = b"TSPP/decryption-service/tx_key/v1";

/// One note the service can open.
#[derive(Debug, Clone)]
pub struct Note {
    pub ciphertext: Vec<u8>,
    pub ephemeral_viewing_public_key: [u8; X25519_PUBLIC_KEY_LEN],
    pub salt: Vec<u8>,
    pub slot_index: u64,
    pub label: DecryptLabel,
}

/// Shielded keys whose notes the service opens.
pub struct ServiceKeys<'a> {
    backend: &'a dyn ExchangeBackend,
    signer: &'a dyn OwnerSigner,
    address: ShieldedAddress,
    grant: Option<&'a ViewGrant>,
    secret: Option<Zeroizing<[u8; NULLIFIER_SECRET_LEN]>>,
}

impl<'a> ServiceKeys<'a> {
    pub(super) fn new(
        backend: &'a dyn ExchangeBackend,
        signer: &'a dyn OwnerSigner,
        address: ShieldedAddress,
        grant: Option<&'a ViewGrant>,
    ) -> Self {
        Self {
            backend,
            signer,
            address,
            grant,
            secret: None,
        }
    }
}

impl ServiceKeys<'_> {
    pub fn address(&self) -> ShieldedAddress {
        self.address
    }

    /// Opens `notes` in order. The reply also carries the nullifier secret.
    pub fn decrypt(&mut self, notes: &[Note]) -> Result<Vec<Vec<u8>>, ClientError> {
        if notes.is_empty() {
            return Ok(Vec::new());
        }
        let items: Vec<DecryptItem> = notes.iter().map(note_item).collect();
        let mut outputs = self.open(items)?;
        self.store_secret(outputs.nullifier_secret);
        Ok(std::mem::take(&mut outputs.plaintexts))
    }

    /// A copy of the nullifier secret. The caller wipes it.
    ///
    /// The first note decrypt supplies it. A spend that has not opened notes fetches it once.
    pub fn nullifier_secret(&mut self) -> Result<[u8; NULLIFIER_SECRET_LEN], ClientError> {
        if self.secret.is_none() {
            let outputs = self.open(Vec::new())?;
            self.store_secret(outputs.nullifier_secret);
        }
        Ok(**self
            .secret
            .as_ref()
            .ok_or_else(|| TvcError::new(ErrorCode::ReleaseBindingMismatch))?)
    }

    /// HKDF seed the wallet uses for local transaction viewing keys.
    pub fn transaction_viewing_seed(&mut self) -> Result<[u8; SHA256_LEN], ClientError> {
        let mut secret = self.nullifier_secret()?;
        let mut seed = [0u8; SHA256_LEN];
        Hkdf::<Sha256>::new(None, &secret)
            .expand(TX_KEY_LABEL, &mut seed)
            .expect("32 bytes fits HKDF-SHA256");
        secret.zeroize();
        Ok(seed)
    }

    fn open(&self, items: Vec<DecryptItem>) -> Result<DecryptedOutputs, ClientError> {
        if items.len() < 2 {
            return decrypt_items_with(self.backend, self.signer, items, self.grant);
        }
        match decrypt_items_with(self.backend, self.signer, items.clone(), self.grant) {
            Err(ClientError::Protocol(error)) if error.code == ErrorCode::RequestTooLarge => {
                let middle = items.len() / 2;
                let mut left = self.open(items[..middle].to_vec())?;
                let mut right = self.open(items[middle..].to_vec())?;
                left.plaintexts.append(&mut right.plaintexts);
                right.nullifier_secret.zeroize();
                Ok(left)
            }
            other => other,
        }
    }

    fn store_secret(&mut self, mut secret: [u8; NULLIFIER_SECRET_LEN]) {
        if self.secret.is_some() {
            secret.zeroize();
            return;
        }
        self.secret = Some(Zeroizing::new(secret));
        secret.zeroize();
    }
}

/// The owner signs this for `grantee`. The window is at most 30 minutes.
pub struct SignViewGrant<'a> {
    pub grantee: [u8; ADDRESS_LEN],
    pub network: Network,
    pub quorum_key_id: &'a str,
    pub quorum_key_epoch: u64,
    pub not_before_ms: u64,
    pub expiry_ms: u64,
}

impl SignViewGrant<'_> {
    pub fn sign(self, owner: &dyn OwnerSigner) -> Result<ViewGrant, ClientError> {
        accept_view_grant_window(self.not_before_ms, self.expiry_ms, self.not_before_ms)?;
        if self.grantee == owner.pubkey() {
            return Err(TvcError::new(ErrorCode::InvalidSignature).into());
        }
        let mut grant = ViewGrant {
            owner: bs58::encode(owner.pubkey()).into_string(),
            grantee: bs58::encode(self.grantee).into_string(),
            network: self.network,
            quorum_key_id: self.quorum_key_id.to_owned(),
            quorum_key_epoch: self.quorum_key_epoch,
            not_before_ms: self.not_before_ms,
            expiry_ms: self.expiry_ms,
            signature: [0; ED25519_SIGNATURE_LEN],
        };
        let digest = view_grant_digest(&grant)?;
        grant.signature = owner.sign_offchain(&view_grant_message(&owner.pubkey(), &digest))?;
        Ok(grant)
    }
}

pub(super) fn grant_owner(
    grantee: &dyn OwnerSigner,
    grant: &ViewGrant,
    policy: &ReleasePolicy,
    now_ms: u64,
) -> Result<[u8; ADDRESS_LEN], ClientError> {
    let grantee_key = address_bytes(&grant.grantee)?;
    let owner = address_bytes(&grant.owner)?;
    if grantee_key != grantee.pubkey()
        || owner == grantee_key
        || grant.network != policy.network
        || grant.quorum_key_id != policy.quorum_key_id
        || grant.quorum_key_epoch != policy.quorum_key_epoch
    {
        return Err(TvcError::new(ErrorCode::InvalidSignature).into());
    }
    accept_view_grant_window(grant.not_before_ms, grant.expiry_ms, now_ms)?;
    Ok(owner)
}

fn address_bytes(address: &str) -> Result<[u8; ADDRESS_LEN], ClientError> {
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature))?;
    bytes
        .try_into()
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature).into())
}

fn note_item(note: &Note) -> DecryptItem {
    DecryptItem {
        ciphertext: note.ciphertext.clone(),
        ephemeral_viewing_public_key: note.ephemeral_viewing_public_key.to_vec(),
        salt: note.salt.clone(),
        slot_index: note.slot_index,
        label: note.label,
        kdf: KdfMode::HkdfSha256Ctr,
    }
}
