// Covers INV-19, INV-20 and INV-22 (pinned network trust: the validation rules shared with `wire/`, and failing closed without a pin).

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { trustFor, validateNetworkTrust, type NetworkTrust } from "../../src/wire/trust.js";

const fixture = JSON.parse(
  readFileSync(new URL("../../../../wire/fixtures/trust.json", import.meta.url), "utf8"),
) as { valid: NetworkTrust; invalid: { name: string; error: string; trust: unknown }[] };

describe("network trust", () => {
  it("accepts the valid Rust fixture", () => {
    expect(validateNetworkTrust(fixture.valid)).toBe(fixture.valid);
  });

  it.each(fixture.invalid)("matches the Rust error code for $name", ({ error, trust }) => {
    expect(() => validateNetworkTrust(trust)).toThrow(expect.objectContaining({ code: error }));
  });

  it.each<[string, (trust: Record<string, unknown>) => void]>([
    ["a missing field", (t) => { delete t.namespace; }],
    ["an unknown network", (t) => { t.network = "testnet"; }],
    ["a non-canonical Quorum key epoch", (t) => { t.quorumKeyEpoch = "01"; }],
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
    expect(() => trustFor("mainnet")).toThrow(expect.objectContaining({ code: "ReleaseNotPinned" }));
  });

  it("uses a supplied trust only for its own network and only when valid", () => {
    expect(trustFor("devnet", fixture.valid)).toBe(fixture.valid);
    expect(() => trustFor("mainnet", fixture.valid)).toThrow(expect.objectContaining({ code: "NetworkMismatch" }));
    const invalid = { ...fixture.valid, quorumKeyId: "" };
    expect(() => trustFor("devnet", invalid)).toThrow(expect.objectContaining({ code: "TrustInvalid" }));
  });
});
