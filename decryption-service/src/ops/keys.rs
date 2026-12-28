//! What the enclave derives from the Quorum master seed. The keys below a user seed are in
//! [`spr_decryption_wire::keys`], because an owner that exported its seed derives them too.

use qos_p256::P256Pair;
use spr_decryption_wire::frame::{FrameSecretKey, FRAME_KEY_SEED_LEN};
use spr_decryption_wire::keys::{hkdf_sha3_512, UserSeed, SEED_VERSION};
use spr_decryption_wire::protocol::ADDRESS_LEN;
use spr_keypair::NullifierKey;
use zeroize::Zeroizing;

use crate::error::OperationError;

pub(crate) const SERVICE_SEED_LEN: usize = 32;

/// The label of [`SEED_VERSION`].
const SERVICE_SEED_LABEL: &[u8] = b"TSPP/decryption-service/seed/v1";
const REQUEST_KEY_LABEL: &[u8] = b"TSPP/decryption-service/request_key/v1";
const USER_SEED_LABEL: &[u8] = b"TSPP/decryption-service/user_seed/v1";

pub(crate) type ServiceSeed = Zeroizing<[u8; SERVICE_SEED_LEN]>;

pub(crate) fn service_seed(quorum: &P256Pair) -> ServiceSeed {
    hkdf_sha3_512(quorum.to_master_seed().as_slice(), &[SERVICE_SEED_LABEL])
}

/// The key clients encrypt requests to. Every replica under one Quorum key has the same one.
pub(crate) fn request_key(service_seed: &ServiceSeed) -> FrameSecretKey {
    let seed: Zeroizing<[u8; FRAME_KEY_SEED_LEN]> =
        hkdf_sha3_512(service_seed.as_slice(), &[REQUEST_KEY_LABEL]);
    FrameSecretKey::from_seed(&seed)
}

pub(crate) fn user_seed(service_seed: &ServiceSeed, address: &[u8; ADDRESS_LEN]) -> UserSeed {
    UserSeed {
        seed_version: SEED_VERSION,
        user_seed: *hkdf_sha3_512(service_seed.as_slice(), &[USER_SEED_LABEL, address]),
    }
}

pub(crate) fn nullifier_public_key(user_seed: &UserSeed) -> Result<[u8; 32], OperationError> {
    NullifierKey::from_secret(user_seed.nullifier_secret().nullifier_secret)
        .pubkey()
        .map_err(|_| OperationError::Unavailable)
}
