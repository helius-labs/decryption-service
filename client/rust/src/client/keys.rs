//! `keys` fetches the public keys only. The first `Decrypt` returns both the
//! plaintexts and the nullifier secret; requesting the secret before opening
//! any UTXO sends one empty `Decrypt`.

use hkdf::Hkdf;
use sha2::Sha256;
use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::protocol::{
    accept_view_grant_window, view_grant_digest, view_grant_message, DecryptItem, DecryptLabel,
    DecryptedOutputs, Network, ViewGrant, ADDRESS_LEN, ED25519_SIGNATURE_LEN, NULLIFIER_SECRET_LEN,
    X25519_PUBLIC_KEY_LEN,
};
use spr_decryption_wire::trust::NetworkTrust;
use spr_keypair::viewing_key::Salt;
use spr_keypair::{ShieldedAddress, ViewingKey, X25519Pubkey};
use zeroize::{Zeroize, Zeroizing};

use super::exchange::{decrypt_items_with, ExchangeClient};
use crate::{ClientError, OwnerSigner};

const TX_KEY_LABEL: &[u8] = b"TSPP/decryption-service/tx_key/v1";

/// One UTXO the service can open.
#[derive(Debug, Clone)]
pub struct Utxo {
    pub ciphertext: Vec<u8>,
    pub ephemeral_viewing_public_key: [u8; X25519_PUBLIC_KEY_LEN],
    pub salt: Vec<u8>,
    pub slot_index: u64,
    pub label: DecryptLabel,
}

/// Shielded keys whose UTXOs the service opens.
pub struct ServiceKeys<'a> {
    client: ExchangeClient<'a>,
    signer: &'a dyn OwnerSigner,
    address: ShieldedAddress,
    grant: Option<&'a ViewGrant>,
    secret: Option<Zeroizing<[u8; NULLIFIER_SECRET_LEN]>>,
}

impl<'a> ServiceKeys<'a> {
    pub(super) fn new(
        client: ExchangeClient<'a>,
        signer: &'a dyn OwnerSigner,
        address: ShieldedAddress,
        grant: Option<&'a ViewGrant>,
    ) -> Self {
        Self {
            client,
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

    /// Opens `utxos` in order. The reply also carries the nullifier secret.
    pub fn decrypt(&mut self, utxos: &[Utxo]) -> Result<Vec<Vec<u8>>, ClientError> {
        if utxos.is_empty() {
            return Ok(Vec::new());
        }
        for (index, utxo) in utxos.iter().enumerate() {
            validate_utxo(index, utxo)?;
        }
        let items: Vec<DecryptItem> = utxos
            .iter()
            .map(|utxo| DecryptItem {
                ciphertext: utxo.ciphertext.clone(),
                ephemeral_viewing_public_key: utxo.ephemeral_viewing_public_key.to_vec(),
                salt: utxo.salt.clone(),
                slot_index: utxo.slot_index,
                label: utxo.label,
            })
            .collect();
        let mut outputs = self.open(&items)?;
        self.store_secret(outputs.nullifier_secret);
        Ok(std::mem::take(&mut outputs.plaintexts))
    }

    /// A copy of the nullifier secret. The caller wipes it.
    ///
    /// The first UTXO decrypt supplies it. A spend that has not opened UTXOs fetches it once.
    pub fn nullifier_secret(&mut self) -> Result<[u8; NULLIFIER_SECRET_LEN], ClientError> {
        if let Some(secret) = &self.secret {
            return Ok(**secret);
        }
        let outputs = self.open(&[])?;
        let secret = outputs.nullifier_secret;
        self.store_secret(secret);
        Ok(secret)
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

    fn open(&self, items: &[DecryptItem]) -> Result<DecryptedOutputs, ClientError> {
        match decrypt_items_with(self.client, self.signer, items, self.grant) {
            Ok(mut outputs) if outputs.plaintexts.len() != items.len() => {
                outputs.nullifier_secret.zeroize();
                Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into())
            }
            Err(ClientError::Protocol(error))
                if items.len() >= 2 && error.code == ErrorCode::RequestTooLarge =>
            {
                let middle = items.len() / 2;
                let mut left = self.open(&items[..middle])?;
                let mut right = self.open(&items[middle..])?;
                left.plaintexts.append(&mut right.plaintexts);
                right.nullifier_secret.zeroize();
                Ok(left)
            }
            other => other,
        }
    }

    fn store_secret(&mut self, mut secret: [u8; NULLIFIER_SECRET_LEN]) {
        if self.secret.is_none() {
            self.secret = Some(Zeroizing::new(secret));
        }
        secret.zeroize();
    }
}

fn validate_utxo(index: usize, utxo: &Utxo) -> Result<(), ClientError> {
    let invalid = || ClientError::InvalidDecryptItem { index };
    let sender_key =
        X25519Pubkey::from_bytes(utxo.ephemeral_viewing_public_key).map_err(|_| invalid())?;
    // X25519 maps every low-order point to all-zero under any clamped scalar,
    // so probing with a fixed scalar rejects the same keys the enclave's ECDH refuses.
    let probe = ViewingKey::from_bytes(&[1u8; 32]);
    probe.ecdh(&sender_key).map_err(|_| invalid())?;
    let _salt: Salt = utxo.salt.as_slice().try_into().map_err(|_| invalid())?;
    match utxo.label {
        DecryptLabel::Transfer => {
            u32::try_from(utxo.slot_index).map_err(|_| invalid())?;
        }
        DecryptLabel::RingDeposit if utxo.slot_index == 0 => {}
        DecryptLabel::RingDeposit => return Err(invalid()),
    }
    Ok(())
}

/// The owner signs this for `grantee`. The window is at most 30 minutes.
pub struct SignViewGrant {
    pub grantee: [u8; ADDRESS_LEN],
    pub network: Network,
    pub not_before_ms: u64,
    pub expiry_ms: u64,
}

impl SignViewGrant {
    pub fn sign(self, owner: &dyn OwnerSigner) -> Result<ViewGrant, ClientError> {
        accept_view_grant_window(self.not_before_ms, self.expiry_ms, self.not_before_ms)?;
        if self.grantee == owner.pubkey() {
            return Err(TvcError::new(ErrorCode::InvalidSignature).into());
        }
        let mut grant = ViewGrant {
            owner: bs58::encode(owner.pubkey()).into_string(),
            grantee: bs58::encode(self.grantee).into_string(),
            network: self.network,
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
    trust: &NetworkTrust,
    now_ms: u64,
) -> Result<[u8; ADDRESS_LEN], ClientError> {
    let grantee_key = address_bytes(&grant.grantee)?;
    let owner = address_bytes(&grant.owner)?;
    let refusal = if grantee_key != grantee.pubkey() || owner == grantee_key {
        Some(ErrorCode::InvalidSignature)
    } else if grant.network != trust.network {
        Some(ErrorCode::NetworkMismatch)
    } else {
        None
    };
    if let Some(code) = refusal {
        return Err(TvcError::new(code).into());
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
