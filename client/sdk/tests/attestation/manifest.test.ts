// Covers INV-17 (strict JSON/UTF-8 manifest envelopes, a threshold of pinned manifest-set approvals,
// the namespace and Quorum key, debug/env refusal). The checks behind the approval are run on
// manifests re-signed by test operators, so each fails on the named field and not on a broken signature.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2";

import { approvedManifest, qosJsonHash } from "../../src/attestation/manifest.js";
import { canonicalizeJsonValue, decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import type { NetworkTrust } from "../../src/wire/trust.js";
import { approval, deployment, envelopeB64, operator, signedManifestEnvelopeB64 } from "../support/manifest.js";

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  "../../../../decryption-service/tests/fixtures/qos-0.12.1-manifest-envelope.json",
);
const MANIFEST_SHA256 = "016748a03b94269ade9b75c7b4231a2940cc3c85aabade226a956ea80ab374b0";

type Envelope = {
  manifest: {
    version: string;
    namespace: { name: string; nonce: string | number; quorumKey: string };
    manifestSet: { threshold: string | number; members: { alias: string; pubKey: string }[] };
    enclave: { pcr0: string; pcr1: string; pcr2: string; pcr3: string };
    pivot: { debugMode: boolean; env?: Record<string, string> };
  };
  manifestSetApprovals: unknown[];
};

function load(): Envelope {
  return JSON.parse(readFileSync(FIXTURE, "utf8")) as Envelope;
}

function trustFor(envelope: Envelope): NetworkTrust {
  const { namespace, manifestSet } = envelope.manifest;
  return {
    network: "devnet",
    namespace: namespace.name,
    manifestSet: {
      threshold: Number(manifestSet.threshold),
      members: manifestSet.members.map((member) => ({ alias: member.alias, publicKey: member.pubKey })),
    },
    quorumKeyId: "quorum",
    quorumKeyEpoch: "1",
    quorumPublicKey: namespace.quorumKey,
  };
}

const b64 = (envelope: unknown) => Buffer.from(JSON.stringify(envelope)).toString("base64");

describe("QOS canonical JSON", () => {
  it("matches the published vectors", () => {
    expect(encodeLowerHex(qosJsonHash({}))).toBe(
      "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    );
    expect(encodeLowerHex(qosJsonHash({ name: "test", threshold: "3", version: "1" }))).toBe(
      "898eaf2263b3ca34a9fb0b59615a16e5819b43c53fabc44396f92128f72ccc7e",
    );
    expect(encodeLowerHex(qosJsonHash({ data: "deadbeef" }))).toBe(
      "03fe564ceddcb54a7a742bd7a4db57318a068cecd22ae44435ce68d35e754e13",
    );
    expect(encodeLowerHex(sha256(new TextEncoder().encode('{"threshold":"1"}')))).toBe(
      encodeLowerHex(qosJsonHash({ threshold: 1 })),
    );
  });

  it("rejects lone surrogates in object keys and values", () => {
    expect(() => qosJsonHash({ a: "\ud800" })).toThrow();
    expect(() => qosJsonHash({ ["\ud800"]: "a" })).toThrow();
  });
});

describe("approved manifest", () => {
  const envelope = load();
  const trust = trustFor(envelope);

  it("accepts the fixture envelope the manifest set signed and returns its hash and own PCR0-3", () => {
    const { enclave } = envelope.manifest;
    expect(approvedManifest(b64(envelope), trust)).toEqual({
      allowedManifestSha256: [decodeLowerHex(MANIFEST_SHA256)],
      expectedPcrs: {
        0: decodeLowerHex(enclave.pcr0),
        1: decodeLowerHex(enclave.pcr1),
        2: decodeLowerHex(enclave.pcr2),
        3: decodeLowerHex(enclave.pcr3),
      },
    });
  });

  it("rejects a mutated manifest, a missing signature, a foreign set, duplicate keys, and non-base64", () => {
    const mutated = structuredClone(envelope);
    mutated.manifest.enclave.pcr0 = "00".repeat(48);
    expect(() => approvedManifest(b64(mutated), trust)).toThrow();

    const missing = structuredClone(envelope);
    missing.manifestSetApprovals = [];
    expect(() => approvedManifest(b64(missing), trust)).toThrow();

    const foreign: NetworkTrust = {
      ...trust,
      manifestSet: {
        ...trust.manifestSet,
        members: trust.manifestSet.members.map((member) => ({ ...member, alias: "someone-else" })),
      },
    };
    expect(() => approvedManifest(b64(envelope), foreign)).toThrow();

    const duplicateKeyJson = JSON.stringify(envelope).replace('"version":"v2"', '"version":"v2","version":"v2"');
    expect(duplicateKeyJson).not.toBe(JSON.stringify(envelope));
    expect(() => approvedManifest(Buffer.from(duplicateKeyJson).toString("base64"), trust)).toThrow();

    expect(() => approvedManifest(b64(envelope).replace(/=*$/, "") + "!", trust)).toThrow();
  });
});

describe("manifest re-signed by its operators", () => {
  const { operators: [op1, op2], trust, manifest } = deployment("resigned");
  const outsider = operator("outsider");
  const op3 = operator("resigned-op3");
  const approvedBy = (...approvals: unknown[]) => () =>
    approvedManifest(envelopeB64(manifest(), approvals), trust);
  const digest = qosJsonHash(manifest());

  it("accepts a manifest both members approved, at any nonce", () => {
    expect(approvedBy(approval(digest, op1), approval(digest, op2))().allowedManifestSha256).toEqual([digest]);
    const earlier = { ...manifest(), namespace: { ...manifest().namespace, nonce: "0" } };
    expect(() => approvedManifest(signedManifestEnvelopeB64(earlier, [op1, op2]), trust)).not.toThrow();
  });

  it("accepts a 2-of-3 set listed in another order with exactly two approvals, and refuses one", () => {
    const pinned = [op1, op2, op3].map(({ alias, pubKey }) => ({ alias, publicKey: pubKey }));
    const twoOfThree: NetworkTrust = { ...trust, manifestSet: { threshold: 2, members: pinned } };
    const listed = manifest();
    listed.manifestSet.members = [op3, op1, op2].map(({ alias, pubKey }) => ({ alias, pubKey }));
    const approvedBySet = (...approvers: (typeof op1)[]) => () =>
      approvedManifest(signedManifestEnvelopeB64(listed, approvers), twoOfThree);
    expect(approvedBySet(op3, op1)).not.toThrow();
    expect(approvedBySet(op2, op3)).not.toThrow();
    expect(approvedBySet(op2)).toThrow();
  });

  it("rejects invalid UTF-8 that a lenient decoder would read as the approved manifest", () => {
    const body = { ...manifest(), pivot: { ...manifest().pivot, args: ["\ufffd"] } };
    const approved = Buffer.from(signedManifestEnvelopeB64(body, [op1, op2]), "base64");
    expect(() => approvedManifest(approved.toString("base64"), trust)).not.toThrow();

    const at = approved.indexOf("\ufffd");
    const invalid = Buffer.concat([approved.subarray(0, at), Buffer.from([0xff]), approved.subarray(at + 3)]);
    expect(new TextDecoder().decode(invalid)).toBe(approved.toString());
    expect(() => approvedManifest(invalid.toString("base64"), trust)).toThrow();
  });

  it("rejects an envelope, manifest, or pivot with a field QOS does not define, or without one it requires", () => {
    const approvals = (body: object) =>
      JSON.parse(Buffer.from(signedManifestEnvelopeB64(body as Envelope["manifest"], [op1, op2]), "base64").toString()) as Record<string, unknown>;
    const encode = (envelope: object) => Buffer.from(JSON.stringify(envelope)).toString("base64");
    const good = approvals(manifest());
    expect(() => approvedManifest(encode(good), trust)).not.toThrow();

    expect(() => approvedManifest(encode({ ...good, extra: 1 }), trust)).toThrow(/BootProofUnverified/);
    const { shareSetApprovals: _shareSetApprovals, ...withoutShareSetApprovals } = good;
    expect(() => approvedManifest(encode(withoutShareSetApprovals), trust)).toThrow(/BootProofUnverified/);
    // A null field is left out of the manifest hash, so the approvals still cover these.
    const nullField = { ...good, manifest: { ...(good.manifest as object), extra: null } };
    expect(() => approvedManifest(encode(nullField), trust)).toThrow(/BootProofUnverified/);
    const nullPivotField = {
      ...good,
      manifest: { ...(good.manifest as object), pivot: { ...manifest().pivot, extra: null } },
    };
    expect(() => approvedManifest(encode(nullPivotField), trust)).toThrow(/BootProofUnverified/);
  });

  it.each<[string, (manifest: Envelope["manifest"]) => void]>([
    ["debug mode", (m) => { m.pivot.debugMode = true; }],
    ["a non-empty pivot environment", (m) => { m.pivot.env = { FOO: "bar" }; }],
    ["another namespace", (m) => { m.namespace.name = "other-ns"; }],
    ["another manifest version", (m) => { m.version = "v1"; }],
    ["another Quorum key", (m) => { m.namespace.quorumKey = op1.pubKey; }],
    ["another threshold", (m) => { m.manifestSet.threshold = "1"; }],
    ["an extra manifest-set member", (m) => { m.manifestSet.members.push({ alias: outsider.alias, pubKey: outsider.pubKey }); }],
    ["a PCR that is not 48 bytes of lowercase hex", (m) => { m.enclave.pcr3 = "AA".repeat(48); }],
  ])("rejects a fully approved manifest with %s", (_name, change) => {
    const changed = manifest();
    change(changed);
    expect(() => approvedManifest(signedManifestEnvelopeB64(changed, [op1, op2]), trust)).toThrow();
  });

  it("returns whatever PCR0-3 the approved manifest names, with no allow-list", () => {
    const other = manifest();
    other.enclave.pcr3 = "78".repeat(48);
    expect(
      approvedManifest(signedManifestEnvelopeB64(other, [op1, op2]), trust).expectedPcrs[3],
    ).toEqual(decodeLowerHex("78".repeat(48)));
  });

  it("counts only distinct pinned members toward the threshold of 2 and refuses a repeated approval", () => {
    for (const approvals of [
      [approval(digest, op1)],
      [approval(digest, op1), approval(digest, op1)],
      // A key outside the set, under its own name and under a member's.
      [approval(digest, op1), approval(digest, outsider)],
      [approval(digest, op1), approval(digest, outsider, op2)],
      // A repeated approval is refused even when the threshold is otherwise met.
      [approval(digest, op1), approval(digest, op1), approval(digest, op2)],
    ]) {
      expect(approvedBy(...approvals)).toThrow();
    }
  });

  it.each([
    ["value", (text: string) => ({ args: [text] })],
    ["key", (text: string) => ({ args: { [text]: "" } })],
  ])("rejects a lone surrogate as a manifest %s", (_name, extra) => {
    // The approvals cover the digest a verifier without the surrogate check would compute,
    // so nothing else in the envelope can be what refuses it.
    const approved = (text: string, escaped: string) => {
      const body = { ...manifest(), pivot: { ...manifest().pivot, ...extra(text) } };
      const lenient = sha256(
        new TextEncoder().encode(
          canonicalizeJsonValue({ ...body, pivot: { ...body.pivot, ...extra("PLACEHOLDER") } })
            .replace("PLACEHOLDER", escaped),
        ),
      );
      return () =>
        approvedManifest(envelopeB64(body, [approval(lenient, op1), approval(lenient, op2)]), trust);
    };
    expect(approved("ok", "ok")).not.toThrow();
    expect(approved("\ud800", "\\ud800")).toThrow();
  });
});
