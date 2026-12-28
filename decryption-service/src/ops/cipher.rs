//! Opening the UTXO ciphertexts of one address.

use spr_decryption_wire::keys::UserSeed;
use spr_decryption_wire::protocol::{DecryptItem, DecryptLabel};
use zeroize::Zeroizing;

use crate::error::OperationError;

/// Opens every item with the UTXO key `user_seed` derives for its tag and salt, wiping partial
/// plaintexts if any item fails. An item with another seed version opens to nothing. The cipher
/// has no authentication tag, so an item encrypted to another address opens to unrelated bytes.
pub(crate) fn open_ciphertexts(
    user_seed: &UserSeed,
    items: &[DecryptItem],
) -> Result<Vec<Vec<u8>>, OperationError> {
    let mut plaintexts = Zeroizing::new(Vec::with_capacity(items.len()));
    for item in items {
        let DecryptLabel::Transfer = item.label;
        let slot = u32::try_from(item.slot_index).map_err(|_| OperationError::Invalid)?;
        plaintexts.push(if item.salt[0] == user_seed.seed_version {
            let key = user_seed.utxo_key(&item.tag, &item.salt);
            key.decrypt(&item.ciphertext, &item.salt, slot)
        } else {
            Vec::new()
        });
    }
    Ok(std::mem::take(&mut *plaintexts))
}
