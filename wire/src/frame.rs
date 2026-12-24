//! The encrypted frame requests and replies travel in: ML-KEM-1024, HKDF-SHA3-512 and
//! AES-256-GCM.
//!
//! ```text
//! (kem_ciphertext, shared_secret) = ML-KEM-1024.Encaps(public_key)
//! okm   = HKDF-SHA3-512(hkdf_salt = empty, ikm = shared_secret, info = domain, 44)
//! frame = kem_ciphertext || AES-256-GCM(key = okm[0..32], nonce = okm[32..44], plaintext)
//! ```
//!
//! This module is the only one that names the KEM. Every shared secret encrypts one frame, so
//! the derived nonce never repeats under its key.

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ml_kem::{
    Decapsulate, DecapsulationKey1024, Encapsulate, EncapsulationKey1024, Generate, KeyExport,
};
use zeroize::Zeroizing;

use crate::error::{ErrorCode, TvcError};
use crate::keys::hkdf_sha3_512;

/// ML-KEM-1024 encapsulation key.
pub const FRAME_PUBLIC_KEY_LEN: usize = 1568;
/// ML-KEM-1024 key generation seed, `d || z` of FIPS 203.
pub const FRAME_KEY_SEED_LEN: usize = 64;
/// ML-KEM-1024 ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;

const AES_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// The AES-GCM ciphertext is as long as the plaintext, so a frame is `plaintext + FRAME_OVERHEAD`.
pub const FRAME_OVERHEAD: usize = KEM_CIPHERTEXT_LEN + TAG_LEN;

/// Which direction a frame travels. A frame sealed for one does not open as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDomain {
    Request,
    Response,
}

impl FrameDomain {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Request => "TSPP/decryption-service/request/v1",
            Self::Response => "TSPP/decryption-service/response/v1",
        }
    }
}

/// A key frames are sealed to: the request key, or a client's response key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramePublicKey(EncapsulationKey1024);

impl FramePublicKey {
    /// Refuses a wrong length and a key that fails the encapsulation key check of FIPS 203,
    /// section 7.2.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TvcError> {
        let invalid = || TvcError::new(ErrorCode::InvalidPublicKey);
        let key = bytes.try_into().map_err(|_| invalid())?;
        EncapsulationKey1024::new(&key)
            .map(Self)
            .map_err(|_| invalid())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// Encrypts `plaintext` to this key under a fresh shared secret.
    pub fn seal(&self, domain: FrameDomain, plaintext: &[u8]) -> Result<Vec<u8>, TvcError> {
        let (kem_ciphertext, shared_secret) = self.0.encapsulate();
        let shared_secret = Zeroizing::new(<[u8; 32]>::from(shared_secret));
        let mut frame = Vec::with_capacity(plaintext.len() + FRAME_OVERHEAD);
        frame.extend_from_slice(&kem_ciphertext);
        frame.extend_from_slice(plaintext);
        let okm = frame_okm(&shared_secret, domain);
        let (key, nonce) = okm.split_at(AES_KEY_LEN);
        let tag = cipher(key)
            .encrypt_in_place_detached(
                Nonce::from_slice(nonce),
                b"",
                &mut frame[KEM_CIPHERTEXT_LEN..],
            )
            .map_err(|_| TvcError::new(ErrorCode::RequestTooLarge))?;
        frame.extend_from_slice(&tag);
        Ok(frame)
    }
}

/// The private half of a frame key. Zeroized on drop.
pub struct FrameSecretKey(DecapsulationKey1024);

impl FrameSecretKey {
    /// A fresh key from the operating system's random source.
    pub fn generate() -> Self {
        Self(DecapsulationKey1024::generate())
    }

    /// `ML-KEM.KeyGen_internal(d, z)` of FIPS 203, with `seed = d || z`.
    pub fn from_seed(seed: &[u8; FRAME_KEY_SEED_LEN]) -> Self {
        Self(DecapsulationKey1024::from_seed((*seed).into()))
    }

    pub fn public_key(&self) -> FramePublicKey {
        FramePublicKey(self.0.encapsulation_key().clone())
    }

    /// The plaintext of `frame`, or `None` when it is truncated, altered, sealed to another key,
    /// or sealed for the other direction.
    pub fn open(&self, domain: FrameDomain, frame: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (kem_ciphertext, rest) = frame.split_at_checked(KEM_CIPHERTEXT_LEN)?;
        let (ciphertext, tag) = rest.split_at_checked(rest.len().checked_sub(TAG_LEN)?)?;
        let shared_secret = self.0.decapsulate(&kem_ciphertext.try_into().ok()?);
        let shared_secret = Zeroizing::new(<[u8; 32]>::from(shared_secret));
        let okm = frame_okm(&shared_secret, domain);
        let (key, nonce) = okm.split_at(AES_KEY_LEN);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        cipher(key)
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                b"",
                plaintext.as_mut_slice(),
                tag.into(),
            )
            .ok()?;
        Some(plaintext)
    }
}

/// Bytes of a frame around `plaintext_len` bytes.
pub const fn frame_len(plaintext_len: usize) -> usize {
    plaintext_len + FRAME_OVERHEAD
}

fn frame_okm(
    shared_secret: &[u8; 32],
    domain: FrameDomain,
) -> Zeroizing<[u8; AES_KEY_LEN + NONCE_LEN]> {
    hkdf_sha3_512(shared_secret, &[domain.label().as_bytes()])
}

fn cipher(key: &[u8]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}
