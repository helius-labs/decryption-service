//! The keys of one send, and the keys that open an owner's UTXOs. The first `Decrypt` returns
//! both the plaintexts and the nullifier secret; requesting the secret before opening any UTXO
//! sends one empty `Decrypt`.

use spr_decryption_wire::constants::SHA256_LEN;
use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::keys::UtxoKey;
use spr_decryption_wire::protocol::{
    accept_view_grant_window, encode_ed25519_signature, view_grant_digest, view_grant_message,
    DecryptItem, DecryptLabel, DecryptedOutputs, IssuedKeys, Network, ViewGrant, ADDRESS_LEN,
    NULLIFIER_SECRET_LEN, SALT_LEN, TAG_LEN,
};
use spr_decryption_wire::trust::NetworkTrust;
use zeroize::{Zeroize, Zeroizing};

use super::exchange::{decrypt_items_with, ExchangeClient};
use crate::{ClientError, OwnerSigner};

/// A Solana address to send to, and the tag the sender publishes with the output: its own owner
/// tag, or the output's view tag in an anonymous transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Recipient {
    pub address: [u8; ADDRESS_LEN],
    pub tag: [u8; TAG_LEN],
}

/// The keys of one transaction. The service never issues them again: use them once, and request
/// new ones when the transaction is rebuilt.
#[derive(Debug, Clone)]
pub struct SendKeys {
    /// Published as the transaction's salt.
    pub salt: [u8; SALT_LEN],
    /// In the order of the recipients asked for.
    pub keys: Vec<RecipientKey>,
}

#[derive(Debug, Clone)]
pub struct RecipientKey {
    /// Encrypts the recipient's UTXOs, with [`SendKeys::salt`] and each output's slot index.
    pub utxo_key: UtxoKey,
    pub nullifier_public_key: [u8; SHA256_LEN],
}

impl From<IssuedKeys> for SendKeys {
    fn from(issued: IssuedKeys) -> Self {
        Self {
            salt: issued.salt,
            keys: issued
                .keys
                .iter()
                .map(|keys| RecipientKey {
                    utxo_key: UtxoKey::from_bytes(&keys.utxo_key),
                    nullifier_public_key: keys.nullifier_public_key,
                })
                .collect(),
        }
    }
}

/// One UTXO the service can open.
#[derive(Debug, Clone)]
pub struct Utxo {
    /// Without the tag that precedes it in a confidential output.
    pub ciphertext: Vec<u8>,
    /// The tag its key was requested with.
    pub tag: [u8; TAG_LEN],
    /// The transaction's salt.
    pub salt: [u8; SALT_LEN],
    pub slot_index: u32,
}

/// Opens the UTXOs of one owner through the service.
pub struct ServiceKeys<'a> {
    client: ExchangeClient<'a>,
    signer: &'a dyn OwnerSigner,
    owner: [u8; ADDRESS_LEN],
    grant: Option<&'a ViewGrant>,
    secret: Option<Zeroizing<[u8; NULLIFIER_SECRET_LEN]>>,
}

impl<'a> ServiceKeys<'a> {
    pub(super) fn new(
        client: ExchangeClient<'a>,
        signer: &'a dyn OwnerSigner,
        owner: [u8; ADDRESS_LEN],
        grant: Option<&'a ViewGrant>,
    ) -> Self {
        Self {
            client,
            signer,
            owner,
            grant,
            secret: None,
        }
    }
}

impl ServiceKeys<'_> {
    /// The address whose UTXOs these keys open: the signer's, or the grant owner's.
    pub fn owner(&self) -> [u8; ADDRESS_LEN] {
        self.owner
    }

    /// Opens `utxos` in order. The reply also carries the nullifier secret.
    ///
    /// The cipher has no authentication tag: recompute each UTXO commitment from its plaintext
    /// and discard those that do not match the chain.
    pub fn decrypt(&mut self, utxos: &[Utxo]) -> Result<Vec<Vec<u8>>, ClientError> {
        if utxos.is_empty() {
            return Ok(Vec::new());
        }
        let items: Vec<DecryptItem> = utxos
            .iter()
            .map(|utxo| DecryptItem {
                ciphertext: utxo.ciphertext.clone(),
                tag: utxo.tag,
                salt: utxo.salt.to_vec(),
                slot_index: utxo.slot_index.into(),
                label: DecryptLabel::Transfer,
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
            signature: Vec::new(),
        };
        let digest = view_grant_digest(&grant)?;
        let message = view_grant_message(&owner.pubkey(), &digest);
        grant.signature = encode_ed25519_signature(&owner.sign_offchain(&message)?);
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
