export const API_VERSION = 1;

export const TVC_APP_PROOF_SCHEME = "SIGNATURE_SCHEME_EPHEMERAL_KEY_P256";
export const TVC_APP_PROOF_KEYS = ["scheme", "public_key", "proof_payload", "signature"] as const;

export const RESULT_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_RESULT_V1";

export const SEC1_COMPRESSED_LEN = 33;
export const SEC1_UNCOMPRESSED_LEN = 65;
export const QOS_P256_PUBLIC_LEN = SEC1_UNCOMPRESSED_LEN * 2;
export const RAW_P256_SIGNATURE_LEN = 64;
export const ED25519_SIGNATURE_LEN = 64;
/** The scheme byte in front of an Ed25519 signature, numbered as in SIMD-0759. */
export const ED25519_SCHEME = 0x00;
/** A scheme byte and the signature. Ed25519 is the only scheme the enclave accepts. */
export const OWNER_SIGNATURE_LEN = 1 + ED25519_SIGNATURE_LEN;

export const NULLIFIER_SECRET_LEN = 31;
export const USER_SEED_LEN = 32;
export const UTXO_KEY_LEN = 32;
export const SALT_LEN = 16;
export const TAG_LEN = 32;
/** Most recipients of one `EncryptionKeys`. */
export const MAX_KEY_RECIPIENTS = 16;

/** The key a frame is sealed to: the request key, or a client's response key. */
export const FRAME_PUBLIC_KEY_LEN = 1568;
export const KEM_CIPHERTEXT_LEN = 1568;
/** KEM ciphertext || AES-GCM tag. The AES-GCM ciphertext is as long as the plaintext. */
export const FRAME_OVERHEAD = KEM_CIPHERTEXT_LEN + 16;
export const SHA256_LEN = 32;
export const SHA384_LEN = 48;

export const MIN_MAINNET_THRESHOLD = 2;
export const MAX_IDENTIFIER_LEN = 128;
/** Largest UTF-8 body of an encrypted HTTP request, and largest sealed result. */
export const MAX_ENCRYPTED_REQUEST_BYTES = 10 * 1024 * 1024;
export const MAX_ENCRYPTED_RESPONSE_BYTES = MAX_ENCRYPTED_REQUEST_BYTES;

export const MAX_U64_BIGINT = 0xffff_ffff_ffff_ffffn;

export const DEFAULT_REQUEST_TIMEOUT_MS = 120_000;
