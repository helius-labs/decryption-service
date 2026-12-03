//! Client error and owner-signing traits.

use std::fmt::{Display, Formatter, Result as FmtResult};

use spr_decryption_wire::decryption_service::{ADDRESS_LEN, ED25519_SIGNATURE_LEN};
use spr_decryption_wire::error::TvcError;

/// Signs the Solana off-chain message for one `Decrypt`.
pub trait OwnerSigner {
    fn pubkey(&self) -> [u8; ADDRESS_LEN];
    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; ED25519_SIGNATURE_LEN], ClientError>;
}

/// Failure without response bytes or key material in the display.
#[derive(Debug)]
pub enum ClientError {
    Protocol(TvcError),
    Transport,
    /// The server rate-limited the request (`HTTP 429`).
    RateLimited {
        /// Parsed numeric `Retry-After` delay in seconds, when present and valid.
        retry_after_secs: Option<u64>,
    },
    ResponseTooLarge,
    Entropy,
    /// The response key could not open the ciphertext.
    InvalidEnvelope,
    /// The HTTPS origin or API key cannot be used.
    InvalidServiceConfig,
}

impl Display for ClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Protocol(error) => match error.detail {
                Some(detail) => write!(f, "{error}: {detail}"),
                None => Display::fmt(error, f),
            },
            Self::Transport => f.write_str("Transport"),
            Self::RateLimited { .. } => f.write_str("RateLimited"),
            Self::ResponseTooLarge => f.write_str("ResponseTooLarge"),
            Self::Entropy => f.write_str("Entropy"),
            Self::InvalidEnvelope => f.write_str("InvalidEncryptedEnvelope"),
            Self::InvalidServiceConfig => f.write_str("InvalidServiceConfig"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<TvcError> for ClientError {
    fn from(error: TvcError) -> Self {
        Self::Protocol(error)
    }
}
