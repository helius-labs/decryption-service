//! Owner Ed25519 address validation, owner signatures, and `ViewGrant` authorization.

use ed25519_dalek::{Signature, VerifyingKey};
use spr_decryption_wire::constants::SHA3_256_LEN;
use spr_decryption_wire::protocol::{
    accept_view_grant_window, decode_ed25519_signature, decrypt_message, view_grant_digest,
    view_grant_message, ViewGrant, ADDRESS_LEN,
};

use crate::enclave::release::Release;
use crate::error::OperationError;

/// Maximum base58 length of a 32-byte Solana address (`ceil(32 * log58(256))`).
const MAX_BASE58_ADDRESS_LEN: usize = 44;

/// Decodes an on-curve Ed25519 address and rejects small-order keys.
pub(crate) fn address_key(address: &str) -> Result<VerifyingKey, OperationError> {
    if address.len() > MAX_BASE58_ADDRESS_LEN {
        return Err(OperationError::Invalid);
    }
    let mut bytes = [0u8; ADDRESS_LEN];
    let len = bs58::decode(address)
        .onto(&mut bytes)
        .map_err(|_| OperationError::Invalid)?;
    if len != ADDRESS_LEN {
        return Err(OperationError::Invalid);
    }
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| OperationError::Invalid)?;
    if key.is_weak() {
        return Err(OperationError::Invalid);
    }
    Ok(key)
}

/// Returns the address in `signer` after strictly checking its signature over the message that
/// `message` builds for it.
pub(crate) fn verify_signer(
    signer: &str,
    signature: &[u8],
    message: impl FnOnce(&[u8; ADDRESS_LEN]) -> Vec<u8>,
) -> Result<[u8; ADDRESS_LEN], OperationError> {
    let key = address_key(signer)?;
    let address = key.to_bytes();
    let signature = decode_ed25519_signature(signature).map_err(|_| OperationError::Invalid)?;
    key.verify_strict(&message(&address), &Signature::from_bytes(signature))
        .map_err(|_| OperationError::Invalid)?;
    Ok(address)
}

/// Resolves the target owner address whose keys open a `Decrypt` batch.
///
/// Without a grant, that address is the signer. With a grant, the signer is
/// the grantee and the target address is the grant owner.
pub(crate) struct DecryptAuthorization<'a> {
    pub signer: &'a str,
    pub signature: &'a [u8],
    pub request_digest: &'a [u8; SHA3_256_LEN],
    pub grant: Option<&'a ViewGrant>,
    pub now_ms: u64,
}

impl DecryptAuthorization<'_> {
    pub(crate) fn address(self, release: &Release) -> Result<[u8; ADDRESS_LEN], OperationError> {
        let signer = verify_signer(self.signer, self.signature, |signer| {
            decrypt_message(signer, release.network, self.request_digest)
        })?;
        let Some(grant) = self.grant else {
            return Ok(signer);
        };
        let grantee = address_key(&grant.grantee)?.to_bytes();
        if grantee != signer || grant.owner == grant.grantee || grant.network != release.network {
            return Err(OperationError::Invalid);
        }
        accept_view_grant_window(grant.not_before_ms, grant.expiry_ms, self.now_ms)
            .map_err(|_| OperationError::Invalid)?;
        let digest = view_grant_digest(grant).map_err(|_| OperationError::Invalid)?;
        verify_signer(&grant.owner, &grant.signature, |owner| {
            view_grant_message(owner, &digest)
        })
    }
}
