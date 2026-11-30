import devnet from "../../releases/devnet.json";
import mainnet from "../../releases/mainnet.json";
import mainnetTrust from "../../trust/mainnet.json";
import { allowedPcrsAreValid } from "../attestation/release-policy.js";
import { MAX_SAFE_INTEGER_BIGINT, MIN_MAINNET_THRESHOLD } from "./constants.js";
import { decodeDecimalU64 } from "./decimal.js";
import { DecryptionServiceError } from "./error.js";
import type { Network, PinnedReleaseAuthorities, SignedReleasePolicy } from "./types.js";

/** The signed release policy and its pinned release authorities. */
export type ReleaseTrust = {
  readonly releasePolicy: SignedReleasePolicy;
  readonly releaseAuthorities: PinnedReleaseAuthorities;
};

/** The releases a set of per-network files pins; `null` in a file pins none for its network. */
export function pinnedReleases(
  files: Readonly<Record<Network, unknown>>,
): Readonly<Partial<Record<Network, ReleaseTrust>>> {
  return Object.freeze(
    Object.fromEntries(Object.entries(files).filter(([, release]) => release !== null)),
  );
}

export type MainnetTrust = {
  readonly releaseAuthorities: PinnedReleaseAuthorities;
  readonly securityDomainId: string;
  readonly quorumPublicKey: string;
  readonly maximumPolicyLifetimeMs: number;
};

const deployedMainnet = mainnet as SignedReleasePolicy | null;
const pinnedMainnetTrust = mainnetTrust as MainnetTrust | null;

export function pinnedMainnetTrustAnchor(): MainnetTrust | null {
  return pinnedMainnetTrust ? structuredClone(pinnedMainnetTrust) : null;
}

export function bindMainnetRelease(
  releasePolicy: SignedReleasePolicy,
  trust: MainnetTrust | null,
): ReleaseTrust {
  if (!trust) throw new DecryptionServiceError("ReleaseNotPinned", "mainnet trust anchors are unavailable");
  const { policy } = releasePolicy;
  const { releaseAuthorities, maximumPolicyLifetimeMs } = trust;
  if (policy.network !== "mainnet" || policy.securityDomainId !== trust.securityDomainId ||
      policy.quorumPublicKey !== trust.quorumPublicKey ||
      !allowedPcrsAreValid(policy.allowedQosIdentityPcrs) ||
      !Number.isSafeInteger(releaseAuthorities.threshold) ||
      releaseAuthorities.threshold < MIN_MAINNET_THRESHOLD ||
      !Number.isSafeInteger(maximumPolicyLifetimeMs) || maximumPolicyLifetimeMs <= 0) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  const validFromMs = decodeDecimalU64(policy.validFromMs);
  const expiresAtMs = decodeDecimalU64(policy.expiresAtMs);
  const lifetime = expiresAtMs - validFromMs;
  if (validFromMs <= 0n || expiresAtMs > MAX_SAFE_INTEGER_BIGINT ||
      lifetime <= 0n || lifetime > BigInt(maximumPolicyLifetimeMs)) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  return structuredClone({ releasePolicy, releaseAuthorities });
}

export const DECRYPTION_SERVICE_RELEASES = pinnedReleases({
  devnet,
  mainnet: deployedMainnet && pinnedMainnetTrust
    ? structuredClone({ releasePolicy: deployedMainnet, releaseAuthorities: pinnedMainnetTrust.releaseAuthorities })
    : null,
});

/** A caller can supply a new mainnet policy; the SDK supplies its independently pinned anchors. */
export function releaseForConnection(network: Network, supplied?: ReleaseTrust): ReleaseTrust {
  if (network === "devnet") return supplied ?? releaseFor(network);
  const policy = supplied?.releasePolicy ?? deployedMainnet;
  if (!policy) throw new DecryptionServiceError("ReleaseNotPinned", "mainnet policy is unavailable");
  return bindMainnetRelease(policy, pinnedMainnetTrust);
}

/**
 * Resolves initial trust anchors for a connection that may also fetch dynamic policies from `policyUrl`.
 * On mainnet, the SDK always supplies its independently pinned `MainnetTrust` and fails closed when absent.
 */
export function connectionTrust(
  network: Network,
  supplied?: ReleaseTrust,
  hasPolicyUrl = false,
): {
  readonly initialPolicy: SignedReleasePolicy | null;
  readonly releaseAuthorities: PinnedReleaseAuthorities;
  readonly mainnetTrust: MainnetTrust | null;
} {
  if (network === "mainnet") {
    const trust = pinnedMainnetTrustAnchor();
    if (!trust) {
      throw new DecryptionServiceError("ReleaseNotPinned", "mainnet trust anchors are unavailable");
    }
    const policy = supplied?.releasePolicy ?? deployedMainnet;
    if (!policy && !hasPolicyUrl) {
      throw new DecryptionServiceError("ReleaseNotPinned", "mainnet policy is unavailable");
    }
    if (policy) {
      bindMainnetRelease(policy, trust);
    }
    return {
      initialPolicy: policy ? structuredClone(policy) : null,
      releaseAuthorities: trust.releaseAuthorities,
      mainnetTrust: trust,
    };
  }
  const release = supplied ?? releaseFor(network);
  return {
    initialPolicy: structuredClone(release.releasePolicy),
    releaseAuthorities: structuredClone(release.releaseAuthorities),
    mainnetTrust: null,
  };
}

/** The release `releases` pins for `network`; a network without one is `ReleaseNotPinned`. */
export function releaseFor(network: Network, releases = DECRYPTION_SERVICE_RELEASES): ReleaseTrust {
  const release = Object.hasOwn(releases, network) ? releases[network] : undefined;
  if (release === undefined) {
    throw new DecryptionServiceError("ReleaseNotPinned", `this package pins no ${network} release`);
  }
  return release;
}
