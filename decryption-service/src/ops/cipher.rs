//! Opening SPR UTXO ciphertexts with a viewing key held in the enclave.

use spr_decryption_wire::protocol::{DecryptItem, DecryptLabel, KdfMode};
use spr_keypair::viewing_key::Salt;
use spr_keypair::{ViewingKey, X25519Pubkey};
use zeroize::Zeroizing;

use crate::error::OperationError;

/// Opens every item under the supplied viewing key, wiping partial plaintexts
/// if any item fails.
///
/// The pool cipher is `spr-keypair`'s `ctr_apply` at the commit pinned in the
/// workspace: HKDF-SHA256 yields 44 bytes, and AES-256-CTR starts at
/// `nonce || 2`. It has no authentication tag.
pub(crate) fn open_ciphertexts(
    viewing: &ViewingKey,
    items: &[DecryptItem],
) -> Result<Vec<Vec<u8>>, OperationError> {
    let mut plaintexts = Zeroizing::new(Vec::with_capacity(items.len()));
    for item in items {
        let sender_key_bytes = item
            .ephemeral_viewing_public_key
            .as_slice()
            .try_into()
            .map_err(|_| OperationError::Invalid)?;
        let sender_key =
            X25519Pubkey::from_bytes(sender_key_bytes).map_err(|_| OperationError::Invalid)?;
        let salt: Salt = item
            .salt
            .as_slice()
            .try_into()
            .map_err(|_| OperationError::Invalid)?;
        let plaintext = match (item.kdf, item.label) {
            (KdfMode::HkdfSha256Ctr, DecryptLabel::Transfer) => {
                let slot = u32::try_from(item.slot_index).map_err(|_| OperationError::Invalid)?;
                viewing.decrypt_utxo(&item.ciphertext, &sender_key, salt, slot)
            }
            (KdfMode::HkdfSha256Ctr, DecryptLabel::RingDeposit) if item.slot_index == 0 => {
                viewing.decrypt_ring_deposit(&item.ciphertext, &sender_key, salt)
            }
            (KdfMode::HkdfSha256Ctr, DecryptLabel::RingDeposit) => {
                return Err(OperationError::Invalid);
            }
        }
        .map_err(|_| OperationError::Invalid)?;
        plaintexts.push(plaintext);
    }
    Ok(std::mem::take(&mut *plaintexts))
}
