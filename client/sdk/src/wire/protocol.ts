import { sha256 } from "@noble/hashes/sha2";
import { concatBytes } from "@noble/hashes/utils";

import { ED25519_SIGNATURE_LEN, RESULT_DIGEST_DOMAIN } from "./constants.js";
import { canonicalizeJsonValue, encodeDecimalU64, encodeLowerHex } from "./encoding.js";
import { DecryptionServiceError } from "./error.js";

export const SERVICE_PROOF_TYPE = "spr.decryption_service.v1";
const SERVICE_REQUEST_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_REQUEST_V1";
const DECRYPT_LABEL = "TSPP/decryption-service/decrypt/v1";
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

export type OperationKind = "ServicePublicKeys" | "ServiceDecrypt";

export type DecryptLabel = "Transfer" | "RingDeposit";

/** Key schedule for one recipient ciphertext. The ciphertext bytes do not carry it. */
export type KdfMode = "HkdfSha256Ctr";

/**
 * One ciphertext to open with the wallet's viewing key. The answer is the
 * cipher's output, which the caller decodes; the enclave interprets nothing.
 */
export type DecryptItem = {
  ciphertext: string;
  /** The sender's ephemeral X25519 public key from the transaction or deposit. */
  ephemeral_viewing_public_key: string;
  salt: string;
  /** Zero for a ring deposit, which carries one envelope. */
  slot_index: string;
  label: DecryptLabel;
  kdf: KdfMode;
};

export type ServiceOperation =
  | { readonly type: "PublicKeys"; readonly address: string }
  | {
      readonly type: "Decrypt";
      readonly signer: string;
      /** The signer's signature over `decryptMessage`. */
      readonly signature: string;
      readonly items: readonly DecryptItem[];
      readonly grant?: ViewGrant;
    };

/** A capability the owner signs locally. The grantee attaches it to `Decrypt`. */
export type ViewGrant = {
  readonly owner: string;
  readonly grantee: string;
  readonly network: Network;
  readonly quorum_key_id: string;
  readonly quorum_key_epoch: string;
  readonly not_before_ms: string;
  readonly expiry_ms: string;
  readonly signature: string;
};

export type ServiceRequest = {
  readonly version: number;
  readonly request_id: string;
  readonly quorum_key_id: string;
  readonly quorum_key_epoch: string;
  readonly client_response_public_key: string;
  readonly operation: ServiceOperation;
};

export type ServiceResult =
  | {
      readonly type: "PublicKeys";
      readonly viewing_public_key: string;
      readonly nullifier_public_key: string;
    }
  | {
      readonly type: "Decrypt";
      readonly nullifier_secret: string;
      /** In the order of the request's `items`. */
      readonly plaintexts: readonly string[];
    };

function domainSeparatedHash(domain: string, payload: Uint8Array): Uint8Array {
  return sha256(concatBytes(te.encode(domain), Uint8Array.of(0), payload));
}

export function resultDigest(encryptedResult: Uint8Array): Uint8Array {
  return domainSeparatedHash(RESULT_DIGEST_DOMAIN, encryptedResult);
}

const SOLANA_OFFCHAIN_PREFIX = te.encode("solana offchain");
/** Exact UTF-8 byte length of `,"signature":"<128 lowercase hex>"` in canonical `Decrypt` JSON. */
const DECRYPT_SIGNATURE_FIELD_JCS_LEN = 15 + ED25519_SIGNATURE_LEN * 2;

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
    request.operation.type === "Decrypt"
      ? unsignedBytes.length + DECRYPT_SIGNATURE_FIELD_JCS_LEN
      : unsignedBytes.length;
  return {
    digest: domainSeparatedHash(SERVICE_REQUEST_DIGEST_DOMAIN, unsignedBytes),
    signedInnerBytes,
  };
}

/** The digest of a request without a `Decrypt`'s signature. */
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
  readonly quorumKeyId: string;
  readonly quorumKeyEpoch: bigint;
  readonly notBeforeMs: bigint;
  readonly expiryMs: bigint;
}): ViewGrant {
  return {
    owner: input.owner,
    grantee: input.grantee,
    network: input.network,
    quorum_key_id: input.quorumKeyId,
    quorum_key_epoch: encodeDecimalU64(input.quorumKeyEpoch),
    not_before_ms: encodeDecimalU64(input.notBeforeMs),
    expiry_ms: encodeDecimalU64(input.expiryMs),
    signature: encodeLowerHex(new Uint8Array(ED25519_SIGNATURE_LEN)),
  };
}

function offchainMessage(label: string, signer: Uint8Array, payload: Uint8Array): Uint8Array {
  // Solana off-chain message v0, UTF-8 format, 1 signer.
  return concatBytes(
    Uint8Array.of(0xff),
    SOLANA_OFFCHAIN_PREFIX,
    Uint8Array.of(0),
    sha256(te.encode(label)),
    Uint8Array.of(0, 1),
    signer,
    Uint8Array.of(payload.length & 0xff, payload.length >> 8),
    payload,
  );
}
