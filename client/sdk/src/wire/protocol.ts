import { sha256 } from "@noble/hashes/sha256";

import {
  type API_VERSION,
  ED25519_SIGNATURE_LEN,
  RELEASE_POLICY_DOMAIN,
  RESULT_DIGEST_DOMAIN,
} from "./constants.js";
import { canonicalizeJsonValue, encodeDecimalU64, encodeLowerHex } from "./encoding.js";
import { DecryptionServiceError } from "./error.js";

export const SERVICE_PROOF_TYPE = "spr.decryption_service.v1";
const SERVICE_REQUEST_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_REQUEST_V1";
const DECRYPT_LABEL = "TSPP/decryption-service/decrypt/v1";
const VIEW_GRANT_LABEL = "TSPP/decryption-service/view-grant/v1";
const VIEW_GRANT_DIGEST_DOMAIN = "SPR_DECRYPTION_SERVICE_VIEW_GRANT_V1";
/** Longest accepted view-grant window. The enclave stores nothing, so expiry is the only revocation. */
export const MAX_VIEW_GRANT_MS = 30n * 60n * 1000n;

const OFFCHAIN_PREFIX_BYTE = 0xff;
const OFFCHAIN_VERSION_V0 = 0;
const OFFCHAIN_FORMAT_UTF8 = 0;
const OFFCHAIN_SIGNER_COUNT = 1;
const BYTE_MASK = 0xff;
const BITS_PER_BYTE = 8;

const te = new TextEncoder();

/**
 * The Solana network the release serves.
 * Every check is equality with the network the checker expects.
 */
export type Network = "devnet" | "mainnet";

/** `value` as a {@link Network}; anything else is `UnknownNetwork`. */
export function requireNetwork(value: unknown): Network {
  if (value !== "devnet" && value !== "mainnet") {
    throw new DecryptionServiceError("UnknownNetwork", "the network must be devnet or mainnet");
  }
  return value;
}

export type OperationKind = "ServicePublicKeys" | "ServiceDecrypt";

/** One manifest-set member. `publicKey` is the QOS key, encrypt key then signing key. */
export type ManifestSetMember = {
  alias: string;
  publicKey: string;
};

/**
 * Independently trusted Nitro PCR0–3 measurements for a QOS enclave release.
 * Never populate these values from an enclave response or a Boot Proof.
 */
export type QosIdentityPcrs = Readonly<Record<0 | 1 | 2 | 3, string>>;

/** The operators who may approve a manifest. The client pins this set. */
export type ManifestSetPolicy = {
  threshold: number;
  members: readonly ManifestSetMember[];
};

export type ReleasePolicy = {
  version: typeof API_VERSION;
  network: Network;
  securityDomainId: string;
  /** QOS namespace name. A manifest for any other namespace is rejected. */
  namespace: string;
  manifestSet: ManifestSetPolicy;
  /** Manifests below this nonce are rejected. The floor starts at zero. */
  minimumManifestNonce: string;
  /** Allowed QOS Nitro identity PCR0–3 tuples (`1..=2`, distinct). */
  allowedQosIdentityPcrs: readonly QosIdentityPcrs[];
  quorumKeyId: string;
  quorumKeyEpoch: string;
  quorumPublicKey: string;
  allowedOperations: readonly OperationKind[];
  /** Maximum UTF-8 bytes of the entire encrypted HTTP request envelope. */
  maxEncryptedRequestBytes: number;
  maxEncryptedResponseBytes: number;
  turnkeyTrustRootId: string;
  validFromMs: string;
  expiresAtMs: string;
  revocationEpoch: string;
};

/** A release authority's 64-byte raw low-S P-256 signature, hex. */
export type ReleaseAuthoritySignature = {
  keyId: string;
  signature: string;
};

export type SignedReleasePolicy = {
  policy: ReleasePolicy;
  authoritySetId: string;
  signatures: readonly ReleaseAuthoritySignature[];
};

export type ReleaseAuthorityKey = {
  keyId: string;
  publicKey: string;
};

export type PinnedReleaseAuthorities = {
  authoritySetId: string;
  threshold: number;
  keys: readonly ReleaseAuthorityKey[];
  /** Policies below the epoch are revoked. */
  minimumRevocationEpoch: string;
};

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

export function domainSeparatedHash(domain: string, payload: Uint8Array): Uint8Array {
  const domainBytes = te.encode(domain);
  const input = new Uint8Array(domainBytes.length + 1 + payload.length);
  input.set(domainBytes, 0);
  input[domainBytes.length] = 0;
  input.set(payload, domainBytes.length + 1);
  return sha256(input);
}

export function resultDigest(encryptedResult: Uint8Array): Uint8Array {
  return domainSeparatedHash(RESULT_DIGEST_DOMAIN, encryptedResult);
}

export function releasePolicyDigest(policyJcs: Uint8Array): Uint8Array {
  return domainSeparatedHash(RELEASE_POLICY_DOMAIN, policyJcs);
}

/** The digest of a request without a `Decrypt`'s signature. */
export function serviceRequestDigest(request: ServiceRequest): Uint8Array {
  const operation: Record<string, unknown> = { ...request.operation };
  delete operation.signature;
  return domainSeparatedHash(
    SERVICE_REQUEST_DIGEST_DOMAIN,
    te.encode(canonicalizeJsonValue({ ...request, operation })),
  );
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
  readonly signature?: Uint8Array;
}): ViewGrant {
  return {
    owner: input.owner,
    grantee: input.grantee,
    network: input.network,
    quorum_key_id: input.quorumKeyId,
    quorum_key_epoch: encodeDecimalU64(input.quorumKeyEpoch),
    not_before_ms: encodeDecimalU64(input.notBeforeMs),
    expiry_ms: encodeDecimalU64(input.expiryMs),
    signature: encodeLowerHex(input.signature ?? new Uint8Array(ED25519_SIGNATURE_LEN)),
  };
}

function offchainMessage(label: string, signer: Uint8Array, payload: Uint8Array): Uint8Array {
  return Uint8Array.of(
    OFFCHAIN_PREFIX_BYTE,
    ...te.encode("solana offchain"),
    OFFCHAIN_VERSION_V0,
    ...sha256(te.encode(label)),
    OFFCHAIN_FORMAT_UTF8,
    OFFCHAIN_SIGNER_COUNT,
    ...signer,
    payload.length & BYTE_MASK,
    payload.length >> BITS_PER_BYTE,
    ...payload,
  );
}
