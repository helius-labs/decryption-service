//! Opening an owner's UTXOs, and view grants. The first `Decrypt` returns both the plaintexts and
//! the nullifier secrets; requesting the secrets before opening any UTXO sends one empty
//! `Decrypt`.

use spr_decryption_wire::error::{ErrorCode, TvcError};
use spr_decryption_wire::keys::NullifierSecret;
use spr_decryption_wire::protocol::{
    accept_view_grant_window, encode_ed25519_signature, view_grant_digest, view_grant_message,
    DecryptItem, DecryptLabel, DecryptedOutputs, Network, ViewGrant, ADDRESS_LEN, SALT_LEN,
    TAG_LEN,
};
use spr_decryption_wire::trust::NetworkTrust;

use super::exchange::{decrypt_items_with, ExchangeClient};
use crate::{ClientError, OwnerSigner};

/// A Solana address to send to, and the sender's owner tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recipient {
    pub address: [u8; ADDRESS_LEN],
    pub tag: [u8; TAG_LEN],
}

/// One UTXO the service can open.
#[derive(Debug, Clone)]
pub struct Utxo {
    /// The output's ciphertext, without `sender_index` and `encrypted_utxo_key`.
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
    grant: Option<&'a ViewGrant>,
    /// Empty until the first reply.
    nullifier_secrets: Vec<NullifierSecret>,
}

impl<'a> ServiceKeys<'a> {
    pub(super) fn new(
        client: ExchangeClient<'a>,
        signer: &'a dyn OwnerSigner,
        grant: Option<&'a ViewGrant>,
    ) -> Self {
        Self {
            client,
            signer,
            grant,
            nullifier_secrets: Vec::new(),
        }
    }
}

impl ServiceKeys<'_> {
    /// Opens `utxos` in order. The reply also carries the nullifier secrets.
    ///
    /// A UTXO whose salt starts with a seed version the service does not know opens to nothing.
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
                salt: utxo.salt,
                slot_index: utxo.slot_index.into(),
                label: DecryptLabel::Transfer,
            })
            .collect();
        let mut outputs = self.open(&items)?;
        self.nullifier_secrets = std::mem::take(&mut outputs.nullifier_secrets);
        Ok(std::mem::take(&mut outputs.plaintexts))
    }

    /// The nullifier secret of each seed version. A UTXO is spent with the one whose version is
    /// the first byte of its salt.
    ///
    /// The first UTXO decrypt supplies them. A spend that has not opened UTXOs fetches them once.
    pub fn nullifier_secrets(&mut self) -> Result<Vec<NullifierSecret>, ClientError> {
        if self.nullifier_secrets.is_empty() {
            self.nullifier_secrets = std::mem::take(&mut self.open(&[])?.nullifier_secrets);
        }
        Ok(self.nullifier_secrets.clone())
    }

    fn open(&self, items: &[DecryptItem]) -> Result<DecryptedOutputs, ClientError> {
        match decrypt_items_with(self.client, self.signer, items, self.grant) {
            Ok(outputs) if outputs.plaintexts.len() != items.len() => {
                Err(TvcError::new(ErrorCode::ReplyBindingMismatch).into())
            }
            Err(ClientError::Protocol(error))
                if items.len() >= 2 && error.code == ErrorCode::RequestTooLarge =>
            {
                let middle = items.len() / 2;
                let mut left = self.open(&items[..middle])?;
                let mut right = self.open(&items[middle..])?;
                left.plaintexts.append(&mut right.plaintexts);
                Ok(left)
            }
            other => other,
        }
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

pub(super) fn accept_grant(
    grantee: &dyn OwnerSigner,
    grant: &ViewGrant,
    trust: &NetworkTrust,
    now_ms: u64,
) -> Result<(), ClientError> {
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
    Ok(())
}

fn address_bytes(address: &str) -> Result<[u8; ADDRESS_LEN], ClientError> {
    let bytes = bs58::decode(address)
        .into_vec()
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature))?;
    bytes
        .try_into()
        .map_err(|_| TvcError::new(ErrorCode::InvalidSignature).into())
}
