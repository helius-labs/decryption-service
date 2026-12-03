import devnet from "../../releases/devnet.json";
import mainnet from "../../releases/mainnet.json";
import mainnetTrust from "../../trust/mainnet.json";
import { allowedPcrsAreValid } from "../attestation/release-policy.js";
import {
  MAX_MAINNET_POLICY_LIFETIME_MS,
  MAX_SAFE_INTEGER_BIGINT,
  MIN_MAINNET_THRESHOLD,
} from "./constants.js";
import { decodeDecimalU64 } from "./encoding.js";
import { DecryptionServiceError } from "./error.js";
import type { Network, PinnedReleaseAuthorities, SignedReleasePolicy } from "./protocol.js";

/** The signed release policy and its pinned release authorities. */
export type ReleaseTrust = {
  readonly releasePolicy: SignedReleasePolicy;
  readonly releaseAuthorities: PinnedReleaseAuthorities;
};

export type MainnetTrust = {
  readonly releaseAuthorities: PinnedReleaseAuthorities;
  readonly securityDomainId: string;
  readonly quorumPublicKey: string;
  readonly maximumPolicyLifetimeMs: number;
};

const deployedMainnet = mainnet as SignedReleasePolicy | null;
const pinnedMainnetTrust = mainnetTrust as MainnetTrust | null;

/** Rejects a mainnet policy outside the independently pinned Quorum key, domain, and lifetime bounds. */
export function bindMainnetRelease(releasePolicy: SignedReleasePolicy, trust: MainnetTrust | null): void {
  if (!trust) throw new DecryptionServiceError("ReleaseNotPinned", "mainnet trust anchors are unavailable");
  const { policy } = releasePolicy;
  const { maximumPolicyLifetimeMs } = trust;
  if (policy.network !== "mainnet" || policy.securityDomainId !== trust.securityDomainId ||
      policy.quorumPublicKey !== trust.quorumPublicKey ||
      !allowedPcrsAreValid(policy.allowedQosIdentityPcrs) ||
      trust.releaseAuthorities.threshold < MIN_MAINNET_THRESHOLD ||
      !(policy.manifestSet.threshold >= MIN_MAINNET_THRESHOLD) ||
      !Number.isSafeInteger(maximumPolicyLifetimeMs) || maximumPolicyLifetimeMs <= 0 ||
      maximumPolicyLifetimeMs > MAX_MAINNET_POLICY_LIFETIME_MS) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
  const validFromMs = decodeDecimalU64(policy.validFromMs);
  const expiresAtMs = decodeDecimalU64(policy.expiresAtMs);
  const lifetime = expiresAtMs - validFromMs;
  if (validFromMs <= 0n || expiresAtMs > MAX_SAFE_INTEGER_BIGINT ||
      lifetime <= 0n || lifetime > BigInt(maximumPolicyLifetimeMs)) {
    throw new DecryptionServiceError("ReleasePolicyInvalid");
  }
}

/** The release each network pins; mainnet is absent until its policy and trust anchors ship. */
export const DECRYPTION_SERVICE_RELEASES: Readonly<Partial<Record<Network, ReleaseTrust>>> =
  Object.freeze({
    devnet: devnet as ReleaseTrust,
    ...(deployedMainnet && pinnedMainnetTrust
      ? {
          mainnet: {
            releasePolicy: deployedMainnet,
            releaseAuthorities: pinnedMainnetTrust.releaseAuthorities,
          },
        }
      : {}),
  });

/**
 * Initial trust anchors for a connection. On mainnet the SDK always supplies its
 * independently pinned `MainnetTrust` and fails closed when absent; the policy
 * store binds and verifies whichever policy it starts from or fetches.
 */
export function connectionTrust(
  network: Network,
  supplied?: ReleaseTrust,
): {
  readonly initialPolicy: SignedReleasePolicy | null;
  readonly releaseAuthorities: PinnedReleaseAuthorities;
  readonly mainnetTrust: MainnetTrust | null;
} {
  if (network === "mainnet") {
    if (!pinnedMainnetTrust) {
      throw new DecryptionServiceError("ReleaseNotPinned", "mainnet trust anchors are unavailable");
    }
    return {
      initialPolicy: supplied?.releasePolicy ?? deployedMainnet,
      releaseAuthorities: pinnedMainnetTrust.releaseAuthorities,
      mainnetTrust: pinnedMainnetTrust,
    };
  }
  const release = supplied ?? releaseFor(network);
  return {
    initialPolicy: release.releasePolicy,
    releaseAuthorities: structuredClone(release.releaseAuthorities),
    mainnetTrust: null,
  };
}

/** The release this package pins for `network`; a network without one is `ReleaseNotPinned`. */
export function releaseFor(network: Network): ReleaseTrust {
  const release = DECRYPTION_SERVICE_RELEASES[network];
  if (release === undefined) {
    throw new DecryptionServiceError("ReleaseNotPinned", `this package pins no ${network} release`);
  }
  return release;
}
