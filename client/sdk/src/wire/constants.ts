export const API_VERSION = 1;

export const TVC_APP_PROOF_SCHEME = "SIGNATURE_SCHEME_EPHEMERAL_KEY_P256";
export const TVC_APP_PROOF_KEYS = ["scheme", "public_key", "proof_payload", "signature"] as const;

export const RESULT_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_RESULT_V1";

export const SEC1_COMPRESSED_LEN = 33;
export const SEC1_UNCOMPRESSED_LEN = 65;
export const QOS_P256_PUBLIC_LEN = SEC1_UNCOMPRESSED_LEN * 2;
export const RAW_P256_SIGNATURE_LEN = 64;
export const ED25519_SIGNATURE_LEN = 64;

export const NULLIFIER_SECRET_LEN = 31;
export const X25519_PUBLIC_KEY_LEN = 33;

export const AES_GCM_NONCE_LEN = 12;
export const AES_GCM_TAG_LEN = 16;
/** nonce || ephemeral key || u32le sealed length || GCM tag. */
export const QOS_ENVELOPE_OVERHEAD =
  AES_GCM_NONCE_LEN + SEC1_UNCOMPRESSED_LEN + 4 + AES_GCM_TAG_LEN;
export const SHA256_LEN = 32;
export const SHA384_LEN = 48;
export const QOS_ENCRYPTION_HMAC_MESSAGE = "qos_encryption_hmac_message";

export const MIN_MAINNET_THRESHOLD = 2;
export const MAX_IDENTIFIER_LEN = 128;
/** Largest UTF-8 body of an encrypted HTTP request, and largest sealed result. */
export const MAX_ENCRYPTED_REQUEST_BYTES = 10 * 1024 * 1024;
export const MAX_ENCRYPTED_RESPONSE_BYTES = MAX_ENCRYPTED_REQUEST_BYTES;

export const MAX_U64_BIGINT = 0xffff_ffff_ffff_ffffn;

export const DEFAULT_REQUEST_TIMEOUT_MS = 120_000;
