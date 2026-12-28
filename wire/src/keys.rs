//! The keys of one address, derived from its user seed, and the UTXO cipher they decrypt.
//!
//! The enclave derives a user seed per address. An owner that exported its user seed derives the
//! same keys without the service.

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::Sha3_512;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::hex;
use crate::protocol::{NULLIFIER_SECRET_LEN, SALT_LEN, TAG_LEN};

/// The seed version of new keys, in the first byte of every salt.
pub const SEED_VERSION: u8 = 1;
pub const USER_SEED_LEN: usize = 32;
pub const UTXO_KEY_LEN: usize = 32;

const NULLIFIER_KEY_LABEL: &[u8] = b"TSPP/decryption-service/nf_key/v1";
const TAG_KEY_LABEL: &[u8] = b"TSPP/decryption-service/tag_key/v1";
const UTXO_KEY_LABEL: &[u8] = b"TSPP/decryption-service/utxo_key/v1";
/// SPR `ConfidentialAes`, which the pinned `spr-keypair` does not include yet.
const CONFIDENTIAL_AES_LABEL: &[u8] = b"TSPP/aes/tx";

/// HKDF-SHA3-512 with an empty HKDF salt. `info` is the concatenation of its parts.
pub fn hkdf_sha3_512<const N: usize>(ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut okm = Zeroizing::new([0u8; N]);
    Hkdf::<Sha3_512>::new(None, ikm)
        .expand_multi_info(info, okm.as_mut_slice())
        .expect("every key is far below the HKDF output limit");
    okm
}

/// The root of one address's keys. Whoever holds it reads every UTXO encrypted to the address
/// under its seed version.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct UserSeed {
    pub seed_version: u8,
    #[serde(with = "hex")]
    pub user_seed: [u8; USER_SEED_LEN],
}

impl UserSeed {
    pub fn nullifier_secret(&self) -> NullifierSecret {
        NullifierSecret {
            seed_version: self.seed_version,
            nullifier_secret: *hkdf_sha3_512(&self.user_seed, &[NULLIFIER_KEY_LABEL]),
        }
    }

    /// The key of the UTXOs sent to this address under `tag` in the transaction that publishes
    /// `salt`. An owner that draws a salt for its own change sets the first byte to
    /// `seed_version`, or the service cannot open the change.
    pub fn utxo_key(&self, tag: &[u8; TAG_LEN], salt: &[u8; SALT_LEN]) -> UtxoKey {
        let tag_key: Zeroizing<[u8; 32]> = hkdf_sha3_512(&self.user_seed, &[TAG_KEY_LABEL, tag]);
        UtxoKey(*hkdf_sha3_512(tag_key.as_slice(), &[UTXO_KEY_LABEL, salt]))
    }
}

impl std::fmt::Debug for UserSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserSeed(..)")
    }
}

/// Spends the UTXOs of one address whose salt starts with `seed_version`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NullifierSecret {
    pub seed_version: u8,
    #[serde(with = "hex")]
    pub nullifier_secret: [u8; NULLIFIER_SECRET_LEN],
}

impl std::fmt::Debug for NullifierSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NullifierSecret(..)")
    }
}

/// Encrypts the UTXOs of one recipient in one transaction.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct UtxoKey(#[serde(with = "hex")] [u8; UTXO_KEY_LEN]);

impl UtxoKey {
    pub fn from_bytes(bytes: &[u8; UTXO_KEY_LEN]) -> Self {
        Self(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; UTXO_KEY_LEN] {
        &self.0
    }

    /// The same key, salt and slot must not encrypt two different plaintexts: they fix the
    /// keystream.
    pub fn encrypt(&self, plaintext: &[u8], salt: &[u8; SALT_LEN], slot_index: u32) -> Vec<u8> {
        let okm: Zeroizing<[u8; 44]> = hkdf_sha3_512(
            &self.0,
            &[CONFIDENTIAL_AES_LABEL, salt, &slot_index.to_be_bytes()],
        );
        let (key, nonce) = okm.split_at(32);
        // The first counter block of AES-256-GCM's keystream, which SPR's AES-CTR starts at.
        let mut counter = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        counter[..12].copy_from_slice(nonce);
        let mut out = plaintext.to_vec();
        Ctr128BE::<Aes256>::new(key.into(), &counter.into()).apply_keystream(&mut out);
        out
    }

    /// There is no authentication tag: a wrong key, salt or slot yields unrelated bytes, which
    /// the wallet finds by recomputing the UTXO commitment.
    pub fn decrypt(&self, ciphertext: &[u8], salt: &[u8; SALT_LEN], slot_index: u32) -> Vec<u8> {
        self.encrypt(ciphertext, salt, slot_index)
    }
}

impl std::fmt::Debug for UtxoKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UtxoKey(..)")
    }
}
