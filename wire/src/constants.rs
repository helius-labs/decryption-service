//! Wire versions, domains, and limits.

pub const API_VERSION: u8 = 1;
pub const TVC_APP_PROOF_SCHEME: &str = "SIGNATURE_SCHEME_EPHEMERAL_KEY_P256";
pub const RESULT_DIGEST_DOMAIN: &[u8] = b"SPR_DECRYPTION_SERVICE_RESULT_V1";

pub const SHA256_LEN: usize = 32;
pub const SHA384_LEN: usize = 48;
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const AES_GCM_TAG_LEN: usize = 16;

pub const SEC1_COMPRESSED_LEN: usize = 33;
pub const SEC1_UNCOMPRESSED_LEN: usize = 65;
pub const QOS_P256_PUBLIC_LEN: usize = SEC1_UNCOMPRESSED_LEN * 2;
pub const RAW_P256_SIGNATURE_LEN: usize = 64;

/// nonce || ephemeral key || u32le sealed length || GCM tag.
/// The sealed length counts ciphertext and tag, and the ciphertext is the same
/// length as the plaintext, so a QOS frame is `plaintext + QOS_ENVELOPE_OVERHEAD`.
pub const QOS_ENVELOPE_OVERHEAD: usize =
    AES_GCM_NONCE_LEN + SEC1_UNCOMPRESSED_LEN + 4 + AES_GCM_TAG_LEN;

/// Maximum clock skew tolerated when validating attestation freshness.
pub const MAX_CLOCK_SKEW_MS: u64 = 60_000;

/// Maximum length of a pinned namespace, Quorum key ID, or manifest-set member alias.
pub const MAX_IDENTIFIER_LEN: usize = 128;

/// Minimum manifest-set threshold on mainnet.
pub const MIN_MAINNET_THRESHOLD: u8 = 2;

/// One SPR indexer page (`PAGE_LIMIT` in the Zolana SDK). One owner signature
/// covers this many UTXOs. The body cap is 10 MiB, not this count.
pub const UTXOS_PER_SIGNATURE: usize = 1_000;

/// Empty confidential recipient ciphertext. Zolana's transfer layout.
pub const EMPTY_RECIPIENT_CIPHERTEXT_LEN: usize = 50;

/// Encrypted HTTP body the service will read, and the encrypted-result ceiling.
/// Same 10 MiB body cap as Photon and the SPR SDK indexer client. An empty
/// indexer page measures 675,396 bytes and fits inside it.
pub const MAX_ENCRYPTED_REQUEST_BYTES: u64 = 10 * 1024 * 1024;
pub const MAX_ENCRYPTED_RESPONSE_BYTES: u64 = MAX_ENCRYPTED_REQUEST_BYTES;
