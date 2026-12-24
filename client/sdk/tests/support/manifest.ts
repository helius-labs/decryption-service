import { qosJsonHash } from "../../src/attestation/manifest.js";
import { encodeLowerHex } from "../../src/wire/encoding.js";
import type { NetworkTrust } from "../../src/wire/trust.js";
import { frameKeyPair } from "./frame.js";
import { qosPublic, secret, signP256Message } from "./p256.js";

/** A manifest-set member whose signing key the test holds. */
export type Operator = {
  readonly alias: string;
  readonly pubKey: string;
  readonly signingSecret: Uint8Array;
};

export function operator(alias: string): Operator {
  const signingSecret = secret(`${alias}-operator-sign`);
  return { alias, pubKey: qosPublic(secret(`${alias}-operator-enc`), signingSecret), signingSecret };
}

/** `signer`'s approval of a manifest digest, recorded under `member`. */
export function approval(digest: Uint8Array, signer: Operator, member: Operator = signer) {
  return {
    member: { alias: member.alias, pubKey: member.pubKey },
    signature: encodeLowerHex(signP256Message(signer.signingSecret, digest)),
  };
}

/** The Boot Proof's base64 envelope of `manifest`, approved by each of `approvers`. */
export function signedManifestEnvelopeB64(manifest: unknown, approvers: readonly Operator[]): string {
  const digest = qosJsonHash(manifest);
  return envelopeB64(manifest, approvers.map((signer) => approval(digest, signer)));
}

export function envelopeB64(manifest: unknown, manifestSetApprovals: readonly unknown[]): string {
  return Buffer.from(JSON.stringify({ manifest, manifestSetApprovals, shareSetApprovals: [] })).toString("base64");
}

/** A two-of-two devnet deployment whose operators the test holds: its trust and the manifest they approve. */
export function deployment(name: string) {
  const operators = [operator(`${name}-op1`), operator(`${name}-op2`)] as const;
  const requestKey = frameKeyPair(`${name}-request`);
  const trust: NetworkTrust = {
    network: "devnet",
    namespace: `${name}-ns`,
    manifestSet: {
      threshold: 2,
      members: operators.map(({ alias, pubKey }) => ({ alias, publicKey: pubKey })),
    },
    quorumPublicKey: qosPublic(secret(`${name}-quorum-enc`), secret(`${name}-quorum-sign`)),
    requestPublicKey: encodeLowerHex(requestKey.publicKey),
  };
  const manifest = () => ({
    version: "v2",
    namespace: { name: trust.namespace, nonce: "4", quorumKey: trust.quorumPublicKey },
    manifestSet: {
      threshold: "2",
      members: operators.map(({ alias, pubKey }) => ({ alias, pubKey })),
    },
    shareSet: { threshold: "1", members: [] as unknown[] },
    enclave: { pcr0: "44".repeat(48), pcr1: "55".repeat(48), pcr2: "66".repeat(48), pcr3: "77".repeat(48) },
    pivot: {
      hash: "11".repeat(32),
      restart: "Never",
      bridgeConfig: [] as unknown[],
      debugMode: false,
      args: [] as string[],
      env: {} as Record<string, string>,
    },
  });
  return { operators, trust, manifest, requestSecretKey: requestKey.secretKey };
}
