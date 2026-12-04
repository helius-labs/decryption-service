// Covers INV-19, INV-20 and INV-22 (pinned network trust: the validation rules shared with `wire/`, and failing closed without a pin).

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { pinnedTrust } from "../../src/index.js";
import { trustFor, validateNetworkTrust, type NetworkTrust } from "../../src/wire/trust.js";

const fixture = JSON.parse(
  readFileSync(new URL("../../../../wire/fixtures/trust.json", import.meta.url), "utf8"),
) as { valid: NetworkTrust; invalid: { name: string; error: string; trust: unknown }[] };

describe("network trust", () => {
  it("accepts the valid Rust fixture", () => {
    expect(validateNetworkTrust(fixture.valid)).toEqual(fixture.valid);
  });

  it("keeps a deep-frozen copy that later changes to the caller's object cannot reach", () => {
    const supplied = structuredClone(fixture.valid) as unknown as { manifestSet: { threshold: number; members: { alias: string }[] } };
    const kept = validateNetworkTrust(supplied);
    supplied.manifestSet.threshold = 1;
    supplied.manifestSet.members[0]!.alias = "replaced";
    expect(kept).toEqual(fixture.valid);
    for (const part of [kept, kept.manifestSet, kept.manifestSet.members, kept.manifestSet.members[0]]) {
      expect(Object.isFrozen(part)).toBe(true);
    }
  });

  it.each(fixture.invalid)("matches the Rust error code for $name", ({ error, trust }) => {
    expect(() => validateNetworkTrust(trust)).toThrow(expect.objectContaining({ code: error }));
  });

  it.each<[string, (trust: Record<string, unknown>) => void]>([
    ["a missing field", (t) => { delete t.namespace; }],
    ["an unknown network", (t) => { t.network = "testnet"; }],
    ["an uppercase Quorum key", (t) => { t.quorumPublicKey = String(t.quorumPublicKey).toUpperCase(); }],
    ["a namespace longer than 128 bytes", (t) => { t.namespace = "n".repeat(129); }],
    ["a fractional threshold", (t) => { (t.manifestSet as { threshold: number }).threshold = 1.5; }],
  ])("rejects %s", (_name, change) => {
    const trust = structuredClone(fixture.valid) as unknown as Record<string, unknown>;
    change(trust);
    expect(() => validateNetworkTrust(trust)).toThrow(expect.objectContaining({ code: "TrustInvalid" }));
  });

  it("pins a valid devnet trust and fails closed on mainnet, which has none yet", () => {
    expect(trustFor("devnet")).toMatchObject({ network: "devnet", manifestSet: { threshold: 2 } });
    expect(() => trustFor("mainnet")).toThrow(expect.objectContaining({ code: "TrustNotPinned" }));
  });

  it("refuses a trust that still carries the Quorum key ID or epoch", () => {
    for (const removed of [{ quorumKeyId: "quorum" }, { quorumKeyEpoch: "1" }]) {
      expect(() => validateNetworkTrust({ ...fixture.valid, ...removed })).toThrow(
        expect.objectContaining({ code: "UnknownJsonField" }),
      );
    }
  });

  it("exports the pinned trust", () => {
    const devnet = JSON.parse(
      readFileSync(new URL("../../../../wire/trust/devnet.json", import.meta.url), "utf8"),
    ) as NetworkTrust;
    expect(pinnedTrust("devnet")).toEqual(devnet);
    expect(() => pinnedTrust("mainnet")).toThrow(expect.objectContaining({ code: "TrustNotPinned" }));
  });

  it("uses a supplied trust only for its own network and only when valid", () => {
    expect(trustFor("devnet", fixture.valid)).toEqual(fixture.valid);
    expect(() => trustFor("mainnet", fixture.valid)).toThrow(expect.objectContaining({ code: "NetworkMismatch" }));
    const invalid = { ...fixture.valid, namespace: "" };
    expect(() => trustFor("devnet", invalid)).toThrow(expect.objectContaining({ code: "TrustInvalid" }));
  });
});
