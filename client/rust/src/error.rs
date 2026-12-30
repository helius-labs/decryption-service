use std::fmt::{Display, Formatter, Result as FmtResult};

use spr_decryption_wire::error::TvcError;
use spr_decryption_wire::protocol::{ADDRESS_LEN, ED25519_SIGNATURE_LEN};

/// Signs the Solana off-chain message for one `Decrypt`.
pub trait OwnerSigner {
    fn pubkey(&self) -> [u8; ADDRESS_LEN];
    fn sign_offchain(&self, message: &[u8]) -> Result<[u8; ED25519_SIGNATURE_LEN], ClientError>;
}

/// Failure without response bytes or key material in the display.
#[derive(Debug)]
pub enum ClientError {
    Protocol(TvcError),
    /// No HTTP response was received.
    Transport,
    /// The server answered `HTTP 5xx`.
    Unavailable,
    /// The server answered another non-2xx status.
    Rejected,
    /// The server rate-limited the request (`HTTP 429`).
    RateLimited {
        /// Parsed numeric `Retry-After` delay in seconds, when present and valid.
        retry_after_secs: Option<u64>,
    },
    ResponseTooLarge,
    /// The response key could not open the ciphertext.
    InvalidEnvelope,
    /// The HTTPS origin or API key cannot be used.
    InvalidServiceConfig,
    /// One item in a decrypt batch cannot be opened by the service.
    InvalidDecryptItem {
        /// Zero-based index of the invalid item in the input batch.
        index: usize,
    },
}

impl Display for ClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        match self {
            Self::Protocol(error) => Display::fmt(error, f),
            Self::Transport => f.write_str("Transport"),
            Self::Unavailable => f.write_str("OperationUnavailable"),
            Self::Rejected => f.write_str("OperationRejected"),
            Self::RateLimited { .. } => f.write_str("OperationRateLimited"),
            Self::ResponseTooLarge => f.write_str("ResponseTooLarge"),
            Self::InvalidEnvelope => f.write_str("InvalidEncryptedEnvelope"),
            Self::InvalidServiceConfig => f.write_str("InvalidServiceConfig"),
            Self::InvalidDecryptItem { index } => write!(f, "InvalidDecryptItem({index})"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<TvcError> for ClientError {
    fn from(error: TvcError) -> Self {
        Self::Protocol(error)
    }
}
