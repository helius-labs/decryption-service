import devnet from "../../../../wire/trust/devnet.json";
import mainnet from "../../../../wire/trust/mainnet.json";
import { requireFramePublicKey } from "../crypto/frame.js";
import { parseQosP256Public } from "../crypto/p256.js";
import { MAX_IDENTIFIER_LEN, MIN_MAINNET_THRESHOLD } from "./constants.js";
import { assertExactObjectKeys, decodeLowerHex } from "./encoding.js";
import { DecryptionServiceError } from "./error.js";
import type { Network } from "./protocol.js";

/** One manifest-set member. `publicKey` is the QOS key, encrypt key then signing key. */
type ManifestSetMember = {
  readonly alias: string;
  readonly publicKey: string;
};

/**
 * The pinned trust of one network: its QOS namespace, the operators who may
 * approve a manifest, the Quorum key, and the request key.
 */
export type NetworkTrust = {
  readonly network: Network;
  /** QOS namespace name. A manifest for any other namespace is rejected. */
  readonly namespace: string;
  readonly manifestSet: {
    readonly threshold: number;
    readonly members: readonly ManifestSetMember[];
  };
  readonly quorumPublicKey: string;
  /** The ML-KEM-1024 key requests are encrypted to. */
  readonly requestPublicKey: string;
};

const PINNED: Readonly<Record<Network, unknown>> = { devnet, mainnet };

function isIdentifier(value: unknown): boolean {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    new TextEncoder().encode(value).length <= MAX_IDENTIFIER_LEN
  );
}

function requireShape(value: unknown, keys: readonly string[]): void {
  assertExactObjectKeys(value, keys, "TrustInvalid");
}

function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object") Object.values(value).forEach(deepFreeze);
  return Object.freeze(value);
}

/**
 * Applies the rules of `NetworkTrust::validate` in `wire/` to an object and returns a deep-frozen
 * copy of it. An unknown field is `UnknownJsonField`; a wrong shape or a broken rule is `TrustInvalid`.
 */
export function validateNetworkTrust(value: unknown): NetworkTrust {
  let trust: NetworkTrust;
  try {
    trust = structuredClone(value) as NetworkTrust;
  } catch {
    throw new DecryptionServiceError("TrustInvalid");
  }
  requireShape(trust, [
    "network",
    "namespace",
    "manifestSet",
    "quorumPublicKey",
    "requestPublicKey",
  ]);
  requireShape(trust.manifestSet, ["threshold", "members"]);
  const { threshold, members } = trust.manifestSet;
  if (!Array.isArray(members)) throw new DecryptionServiceError("TrustInvalid");
  for (const member of members) requireShape(member, ["alias", "publicKey"]);
  const minimum = trust.network === "mainnet" ? MIN_MAINNET_THRESHOLD : 1;
  try {
    parseQosP256Public(decodeLowerHex(trust.quorumPublicKey));
    requireFramePublicKey(decodeLowerHex(trust.requestPublicKey));
    for (const member of members) parseQosP256Public(decodeLowerHex(member.publicKey));
  } catch {
    throw new DecryptionServiceError("TrustInvalid");
  }
  if (
    (trust.network !== "devnet" && trust.network !== "mainnet") ||
    !isIdentifier(trust.namespace) ||
    !Number.isSafeInteger(threshold) ||
    threshold < minimum ||
    threshold > members.length ||
    !members.every((member) => isIdentifier(member.alias)) ||
    new Set(members.map((member) => member.alias)).size !== members.length ||
    new Set(members.map((member) => member.publicKey)).size !== members.length
  ) {
    throw new DecryptionServiceError("TrustInvalid");
  }
  return deepFreeze(trust);
}

/** A validated copy of `supplied`, or of the trust this package pins for `network`; a network without one is `TrustNotPinned`. */
export function trustFor(network: Network, supplied?: NetworkTrust): NetworkTrust {
  const trust = supplied ?? PINNED[network];
  if (trust === null) throw new DecryptionServiceError("TrustNotPinned");
  const valid = validateNetworkTrust(trust);
  if (valid.network !== network) throw new DecryptionServiceError("NetworkMismatch");
  return valid;
}

/** The trust this package pins for `network`. */
export function pinnedTrust(network: Network): NetworkTrust {
  return trustFor(network);
}
