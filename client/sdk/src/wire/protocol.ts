import { sha3_256 } from "@noble/hashes/sha3";
import { concatBytes } from "@noble/hashes/utils";

import {
  ED25519_SCHEME,
  ED25519_SIGNATURE_LEN,
  OWNER_SIGNATURE_LEN,
  RESULT_DIGEST_DOMAIN,
} from "./constants.js";
import { canonicalizeJsonValue, encodeDecimalU64, encodeLowerHex } from "./encoding.js";
import { DecryptionServiceError } from "./error.js";

export const SERVICE_PROOF_TYPE = "spr.decryption_service.v1";
const SERVICE_REQUEST_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_REQUEST_V1";
const DECRYPT_LABEL = "TSPP/decryption-service/decrypt/v1";
const EXPORT_LABEL = "TSPP/decryption-service/export/v1";
/** Shown to the owner in front of `EXPORT_LABEL`. */
const EXPORT_WARNING =
  "WARNING: this exports the key to all past and future private payments to this address. Whoever receives it can read them, and this cannot be undone.";
const VIEW_GRANT_LABEL = "TSPP/decryption-service/view-grant/v1";
const VIEW_GRANT_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1";
/** Longest accepted view-grant window. The enclave stores nothing, so expiry is the only revocation. */
export const MAX_VIEW_GRANT_MS = 30n * 60n * 1000n;

const te = new TextEncoder();

/**
 * The Solana network a deployment serves.
 * Every check is equality with the network the checker expects.
 */
export type Network = "devnet" | "mainnet";

/** `value` as a {@link Network}; anything else is `UnknownNetwork`. */
export function requireNetwork(value: unknown): Network {
  if (value !== "devnet" && value !== "mainnet") {
    throw new DecryptionServiceError("UnknownNetwork");
  }
  return value;
}

export type OperationKind = "ServiceEncryptionKeys" | "ServiceDecrypt" | "ServiceExport";

/**
 * One ciphertext to open with the key the enclave issued for it. The answer is the
 * cipher's output, which the caller decodes; the enclave interprets nothing.
 */
export type DecryptItem = {
  /** The output's ciphertext, without `sender_index` and `encrypted_utxo_key`. */
  ciphertext: string;
  /** The tag the UTXO key was requested with. */
  tag: string;
  /** The transaction's salt. */
  salt: string;
  slot_index: string;
  label: "Transfer";
};

/** A base58 address to send to, and the sender's owner tag. */
export type KeyRecipient = {
  readonly address: string;
  readonly tag: string;
};

export type ServiceOperation =
  | { readonly type: "EncryptionKeys"; readonly recipients: readonly KeyRecipient[] }
  | {
      readonly type: "Decrypt";
      readonly signer: string;
      /** The signer's signature over `decryptMessage`. */
      readonly signature: string;
      readonly items: readonly DecryptItem[];
      readonly grant?: ViewGrant;
    }
  | {
      readonly type: "Export";
      readonly owner: string;
      /** The owner's signature over `exportMessage`. */
      readonly signature: string;
    };

/** A capability the owner signs locally. The grantee attaches it to `Decrypt`. */
export type ViewGrant = {
  readonly owner: string;
  readonly grantee: string;
  readonly network: Network;
  readonly not_before_ms: string;
  readonly expiry_ms: string;
  readonly signature: string;
};

export type ServiceRequest = {
  readonly version: number;
  /** Fresh for every request: it is what makes one request's digest differ from another's. */
  readonly client_response_public_key: string;
  readonly operation: ServiceOperation;
};

export type ServiceResult =
  | {
      readonly type: "EncryptionKeys";
      /** Published as the transaction's salt. Its first byte is the seed version. */
      readonly salt: string;
      /** In the order of the request's `recipients`. */
      readonly keys: readonly {
        readonly utxo_key: string;
        readonly nullifier_public_key: string;
      }[];
    }
  | {
      readonly type: "Decrypt";
      /** One per seed version. */
      readonly nullifier_secrets: readonly {
        readonly seed_version: number;
        readonly nullifier_secret: string;
      }[];
      /** In the order of the request's `items`. Empty for an item with an unknown seed version. */
      readonly plaintexts: readonly string[];
    }
  | {
      readonly type: "Export";
      /** One per seed version. */
      readonly user_seeds: readonly { readonly seed_version: number; readonly user_seed: string }[];
    };

function domainSeparatedHash(domain: string, payload: Uint8Array): Uint8Array {
  return sha3_256(concatBytes(te.encode(domain), Uint8Array.of(0), payload));
}

export function resultDigest(encryptedResult: Uint8Array): Uint8Array {
  return domainSeparatedHash(RESULT_DIGEST_DOMAIN, encryptedResult);
}

const SOLANA_OFFCHAIN_PREFIX = te.encode("solana offchain");
/** Exact UTF-8 byte length of `,"signature":"<130 lowercase hex>"` in canonical `Decrypt` and `Export` JSON. */
const SIGNATURE_FIELD_JCS_LEN = 15 + OWNER_SIGNATURE_LEN * 2;

/** `ED25519_SCHEME || signature` in hex, as `Decrypt`, `Export` and a view grant carry it. */
export function encodeEd25519Signature(signature: Uint8Array): string {
  if (signature.length !== ED25519_SIGNATURE_LEN) {
    throw new DecryptionServiceError("InvalidSignature");
  }
  return encodeLowerHex(concatBytes(Uint8Array.of(ED25519_SCHEME), signature));
}

/**
 * Computes both `serviceRequestDigest` and the exact UTF-8 byte length of the signed
 * canonical JSON in a single canonicalization pass.
 */
export function serviceRequestDigestAndSignedLen(
  request: ServiceRequest,
): { readonly digest: Uint8Array; readonly signedInnerBytes: number } {
  const operation: Record<string, unknown> = { ...request.operation };
  delete operation.signature;
  const unsignedBytes = te.encode(canonicalizeJsonValue({ ...request, operation }));
  const signedInnerBytes =
    request.operation.type === "EncryptionKeys"
      ? unsignedBytes.length
      : unsignedBytes.length + SIGNATURE_FIELD_JCS_LEN;
  return {
    digest: domainSeparatedHash(SERVICE_REQUEST_DIGEST_DOMAIN, unsignedBytes),
    signedInnerBytes,
  };
}

/** The digest of a request without the operation's signature. */
export function serviceRequestDigest(request: ServiceRequest): Uint8Array {
  return serviceRequestDigestAndSignedLen(request).digest;
}

/** What an owner signs for one `Decrypt`: a Solana off-chain message v0 with one signer. */
export function decryptMessage(
  signer: Uint8Array,
  network: Network,
  requestDigest: Uint8Array,
): Uint8Array {
  const payload = te.encode(`${DECRYPT_LABEL}/${network}/${encodeLowerHex(requestDigest)}`);
  return offchainMessage(DECRYPT_LABEL, signer, payload);
}

/** What an owner signs for one `Export`: a Solana off-chain message v0 with one signer. */
export function exportMessage(
  owner: Uint8Array,
  network: Network,
  requestDigest: Uint8Array,
): Uint8Array {
  const payload = te.encode(
    `${EXPORT_WARNING} ${EXPORT_LABEL}/${network}/${encodeLowerHex(requestDigest)}`,
  );
  return offchainMessage(EXPORT_LABEL, owner, payload);
}

/** `H(VIEW_GRANT_DIGEST_DOMAIN, JCS(grant))`, without the owner's signature. */
export function viewGrantDigest(grant: ViewGrant): Uint8Array {
  const { signature: _signature, ...signed } = grant;
  return domainSeparatedHash(VIEW_GRANT_DIGEST_DOMAIN, te.encode(canonicalizeJsonValue(signed)));
}

/** What the owner signs for a view grant: a Solana off-chain message v0 with one signer. */
export function viewGrantMessage(owner: Uint8Array, grantDigest: Uint8Array): Uint8Array {
  const payload = te.encode(`${VIEW_GRANT_LABEL}/${encodeLowerHex(grantDigest)}`);
  return offchainMessage(VIEW_GRANT_LABEL, owner, payload);
}

/** Accept `nowMs` inside `[notBeforeMs, expiryMs)` when the span is at most [`MAX_VIEW_GRANT_MS`]. */
export function acceptViewGrantWindow(notBeforeMs: bigint, expiryMs: bigint, nowMs: bigint): void {
  const span = expiryMs - notBeforeMs;
  if (span <= 0n || span > MAX_VIEW_GRANT_MS || nowMs < notBeforeMs || nowMs >= expiryMs) {
    throw new DecryptionServiceError("ExpiredRequest");
  }
}

export function viewGrantWire(input: {
  readonly owner: string;
  readonly grantee: string;
  readonly network: Network;
  readonly notBeforeMs: bigint;
  readonly expiryMs: bigint;
}): ViewGrant {
  return {
    owner: input.owner,
    grantee: input.grantee,
    network: input.network,
    not_before_ms: encodeDecimalU64(input.notBeforeMs),
    expiry_ms: encodeDecimalU64(input.expiryMs),
    signature: encodeEd25519Signature(new Uint8Array(ED25519_SIGNATURE_LEN)),
  };
}

function offchainMessage(label: string, signer: Uint8Array, payload: Uint8Array): Uint8Array {
  // Solana off-chain message v0, UTF-8 format, 1 signer.
  return concatBytes(
    Uint8Array.of(0xff),
    SOLANA_OFFCHAIN_PREFIX,
    Uint8Array.of(0),
    sha3_256(te.encode(label)),
    Uint8Array.of(0, 1),
    signer,
    Uint8Array.of(payload.length & 0xff, payload.length >> 8),
    payload,
  );
}
