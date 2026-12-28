// Covers INV-05 (reply sealed to the signed response key), INV-07 (pre-signing request ceiling, plaintext count),
// INV-10 (view-grant validation), INV-28 (transport mapping, no redirects), and INV-29 (deadlines & key wiping).

import { readFileSync } from "node:fs";
import { address, getAddressDecoder, signatureBytes, type SignableMessage } from "@solana/kit";
import { ed25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { expect, it, vi } from "vitest";

import { awaitWithSignal } from "../../src/connection/http.js";
import type { DecryptionServiceSession } from "../../src/connection/session.js";
import * as frame from "../../src/crypto/frame.js";
import { encryptUtxo } from "../../src/crypto/user-keys.js";
import { decodeLowerHex, encodeLowerHex } from "../../src/wire/encoding.js";
import { MAX_ENCRYPTED_REQUEST_BYTES } from "../../src/wire/constants.js";
import { DecryptionServiceError } from "../../src/wire/error.js";
import * as exchange from "../../src/client/exchange.js";
import { decryptionServiceFromSession, signViewGrant } from "../../src/client/decryption.js";
import {
  decryptMessage,
  exportMessage,
  serviceRequestDigest,
  type ServiceRequest,
  type ViewGrant,
} from "../../src/wire/protocol.js";
import type { NetworkTrust } from "../../src/wire/trust.js";
import { enclaveReply, openRequest, testUserSeed } from "../support/enclave.js";
import { frameKeyPair } from "../support/frame.js";

const ownerAddress = address("11111111111111111111111111111111");
const granteeAddress = address("So11111111111111111111111111111111111111112");
const requestKey = frameKeyPair("decryption-request");
const tag = new Uint8Array(32).fill(4);
const recipient = { address: ownerAddress, tag };

function fixture() {
  const publicKey = encodeLowerHex(p256.getPublicKey(new Uint8Array(32).fill(1), false));
  const trust: NetworkTrust = {
    network: "devnet",
    namespace: "fixture-namespace",
    manifestSet: { threshold: 1, members: [] },
    quorumPublicKey: publicKey + publicKey,
    requestPublicKey: encodeLowerHex(requestKey.publicKey),
  };
  const fetch = vi.fn(async (_url: unknown, _init?: RequestInit) => new Response("", { status: 503 }));
  const session: DecryptionServiceSession = {
    endpoint: new URL("https://example.invalid"),
    apiKey: "test-key",
    transport: { fetch },
    trust,
    verifyReplyTrust: async () => {},
  };
  /** Answers as the enclave does, or with `result`, and records each request. */
  const answer = (result?: unknown, sealTo?: () => Uint8Array | undefined) => {
    const requests: ServiceRequest[] = [];
    const sealed: Uint8Array[] = [];
    const ephemeralSigningSecret = new Uint8Array(32).fill(2);
    const ephemeralHalf = encodeLowerHex(p256.getPublicKey(ephemeralSigningSecret, false));
    fetch.mockImplementation(async (_url, init) => {
      const receiver = sealTo?.();
      const reply = enclaveReply(init?.body, {
        requestSecretKey: requestKey.secretKey,
        ephemeralPublicKey: ephemeralHalf + ephemeralHalf,
        ephemeralSigningSecret,
        bootProof: { awsAttestationDocB64: "AA==", ephemeralPublicKeyHex: "", qosManifestEnvelopeB64: "AA==" },
        ...(receiver ? { sealTo: receiver } : {}),
        ...(result === undefined ? {} : { result }),
      });
      requests.push(reply.request);
      sealed.push(reply.sealed);
      return reply.response;
    });
    return { requests, sealed };
  };
  return { session, fetch, answer };
}

/** An owner whose signatures the test can verify. */
function keyPairSigner(fill: number) {
  const secretKey = new Uint8Array(32).fill(fill);
  const publicKey = ed25519.getPublicKey(secretKey);
  const signerAddress = getAddressDecoder().decode(publicKey);
  const signMessages = vi.fn(async (messages: readonly SignableMessage[]) =>
    messages.map(({ content }) => ({ [signerAddress]: signatureBytes(ed25519.sign(content, secretKey)) })),
  );
  return { address: signerAddress, publicKey, signMessages };
}

it("asks for UTXO keys with the request key from the pin", async () => {
  const { session, fetch } = fixture();
  const service = decryptionServiceFromSession(session);

  await expect(service.encryptionKeys([recipient])).rejects.toMatchObject({ code: "OperationUnavailable" });

  expect(String(fetch.mock.calls[0]?.[0])).toBe("https://example.invalid/v1/decryption/operations");
  expect(fetch.mock.calls[0]?.[1]).toMatchObject({ method: "POST", redirect: "error" });
  const body = JSON.parse(fetch.mock.calls[0]?.[1]?.body as string) as { ciphertext: string };
  expect(Object.keys(body).sort()).toEqual(["ciphertext"]);
  const request = openRequest(fetch.mock.calls[0]?.[1]?.body, requestKey.secretKey);
  expect(Object.keys(request).sort()).toEqual(["client_response_public_key", "operation", "version"]);
  expect(request).toMatchObject({ version: 1 });
  expect(request.operation).toEqual({
    type: "EncryptionKeys",
    recipients: [{ address: ownerAddress, tag: "04".repeat(32) }],
  });
});

it("opens a reply sealed to the request's response key, which no second key opens", async () => {
  const { session, answer } = fixture();
  const stranger = frameKeyPair("stranger");
  let sealTo: Uint8Array | undefined;
  const { sealed, requests } = answer(undefined, () => sealTo);
  const service = decryptionServiceFromSession(session);

  await expect(service.encryptionKeys([recipient])).resolves.toMatchObject({ keys: [{}] });
  expect(() => frame.openFrame("response", stranger.secretKey, sealed[0]!)).toThrow("InvalidEncryptedEnvelope");

  // A replica that seals to the second key instead produces a reply only that key opens.
  sealTo = stranger.publicKey;
  await expect(service.encryptionKeys([recipient])).rejects.toMatchObject({ code: "InvalidEncryptedEnvelope" });
  expect(() => frame.openFrame("response", stranger.secretKey, sealed[1]!)).not.toThrow();
  // Each request carries its own response key.
  expect(requests[0]!.client_response_public_key).not.toBe(requests[1]!.client_response_public_key);
});

it("returns one key per recipient, in order, that encrypts what the owner then opens", async () => {
  const { session, answer } = fixture();
  const { requests } = answer();
  const service = decryptionServiceFromSession(session);
  const owner = keyPairSigner(6);
  const otherTag = new Uint8Array(32).fill(5);
  const { salt, keys: issued } = await service.encryptionKeys([
    { address: owner.address, tag },
    { address: owner.address, tag: otherTag },
    recipient,
  ]);
  expect(salt).toHaveLength(16);
  expect(issued.map(({ utxoKey }) => utxoKey)).toEqual([
    testUserSeed(owner.address).utxoKey(tag, salt),
    testUserSeed(owner.address).utxoKey(otherTag, salt),
    testUserSeed(ownerAddress).utxoKey(tag, salt),
  ]);

  const plaintext = new TextEncoder().encode("ten usdc");
  const ciphertext = encryptUtxo(plaintext, { utxoKey: issued[1]!.utxoKey, salt, slotIndex: 3 });
  const keys = service.keys(owner);
  const utxo = { ciphertext, tag: otherTag, salt, slotIndex: 3 };
  const unknownVersion = { ...utxo, salt: salt.slice().fill(2, 0, 1) };
  expect(await keys.decrypt([utxo, unknownVersion])).toEqual([plaintext, new Uint8Array()]);
  expect(await keys.nullifierSecrets()).toEqual([testUserSeed(owner.address).nullifierSecret()]);
  expect(requests).toHaveLength(2);

  // The owner signed the Decrypt message for exactly this request.
  const request = requests[1]!;
  if (request.operation.type !== "Decrypt") throw new Error("expected a Decrypt");
  const signature = decodeLowerHex(request.operation.signature);
  expect([signature.length, signature[0]]).toEqual([65, 0]);
  const message = decryptMessage(owner.publicKey, "devnet", serviceRequestDigest(request));
  expect(ed25519.verify(signature.subarray(1), message, owner.publicKey)).toBe(true);
  keys.destroy();
});

it("refuses a bad recipient list before sending anything", async () => {
  const { session, fetch } = fixture();
  const service = decryptionServiceFromSession(session);
  const distinct = (count: number) =>
    Array.from({ length: count }, (_, i) => ({ address: ownerAddress, tag: new Uint8Array(32).fill(i) }));
  for (const recipients of [
    [],
    distinct(17),
    [recipient, { address: ownerAddress, tag: tag.slice() }],
    [{ address: ownerAddress, tag: new Uint8Array(31) }],
    [{ address: ownerAddress, tag: new Uint8Array(33) }],
  ]) {
    await expect(service.encryptionKeys(recipients)).rejects.toMatchObject({ code: "InvalidRecipients" });
  }
  expect(fetch).not.toHaveBeenCalled();

  // Sixteen, and one tag for two addresses, are sent.
  for (const recipients of [distinct(16), [recipient, { address: granteeAddress, tag }]]) {
    await expect(service.encryptionKeys(recipients)).rejects.toMatchObject({ code: "OperationUnavailable" });
  }
  expect(fetch).toHaveBeenCalledTimes(2);
});

it("requires a well-formed key per recipient in an EncryptionKeys reply", async () => {
  const { session, answer } = fixture();
  const service = decryptionServiceFromSession(session);
  const key = { utxo_key: "11".repeat(32), nullifier_public_key: "22".repeat(32) };
  const good = { type: "EncryptionKeys", salt: "33".repeat(16), keys: [key] };
  answer(good);
  await expect(service.encryptionKeys([recipient])).resolves.toEqual({
    salt: new Uint8Array(16).fill(0x33),
    keys: [{ utxoKey: new Uint8Array(32).fill(0x11), nullifierPublicKey: new Uint8Array(32).fill(0x22) }],
  });
  for (const [result, code] of [
    [{ ...good, keys: [] }, "ReplyBindingMismatch"],
    [{ ...good, keys: [key, key] }, "ReplyBindingMismatch"],
    [{ ...good, keys: "1" }, "ReplyBindingMismatch"],
    [{ ...good, type: "Export" }, "ReplyBindingMismatch"],
    [{ ...good, salt: "33".repeat(15) }, "InvalidHex"],
    [{ ...good, salt: "AA".repeat(16) }, "InvalidHex"],
    [{ ...good, keys: [{ ...key, utxo_key: "11".repeat(31) }] }, "InvalidHex"],
    [{ ...good, keys: [{ ...key, nullifier_public_key: "22".repeat(33) }] }, "InvalidHex"],
    [{ ...good, keys: [{ ...key, extra: 1 }] }, "UnknownJsonField"],
    [{ ...good, keys: [{ utxo_key: key.utxo_key }] }, "InvalidCanonicalJson"],
    [{ ...good, extra: 1 }, "UnknownJsonField"],
    [{ type: good.type, keys: good.keys }, "InvalidCanonicalJson"],
  ] as const) {
    answer(result);
    await expect(service.encryptionKeys([recipient]), JSON.stringify(result)).rejects.toMatchObject({ code });
  }
});

it("exports the seeds of the owner that signed the Export message", async () => {
  const { session, answer } = fixture();
  const service = decryptionServiceFromSession(session);
  const owner = keyPairSigner(6);
  const { requests } = answer();
  const [seed, ...others] = await service.exportUserSeeds(owner);
  expect(others).toEqual([]);
  expect(seed!.seedVersion).toBe(1);
  expect(seed!.toBytes()).toEqual(testUserSeed(owner.address).toBytes());

  const request = requests[0]!;
  if (request.operation.type !== "Export") throw new Error("expected an Export");
  expect(Object.keys(request.operation).sort()).toEqual(["owner", "signature", "type"]);
  expect(request.operation.owner).toBe(owner.address);
  const signature = decodeLowerHex(request.operation.signature);
  expect([signature.length, signature[0]]).toEqual([65, 0]);
  const digest = serviceRequestDigest(request);
  const signs = (message: Uint8Array) => ed25519.verify(signature.subarray(1), message, owner.publicKey);
  expect(signs(exportMessage(owner.publicKey, "devnet", digest))).toBe(true);
  expect(signs(decryptMessage(owner.publicKey, "devnet", digest))).toBe(false);

  for (const [result, code] of [
    [{ type: "Export", user_seeds: [{ seed_version: 1, user_seed: "11".repeat(31) }] }, "InvalidHex"],
    [{ type: "Export", user_seeds: [{ seed_version: "1", user_seed: "11".repeat(32) }] }, "InvalidCanonicalJson"],
    [{ type: "Export", user_seeds: [{ user_seed: "11".repeat(32) }] }, "InvalidCanonicalJson"],
    [{ type: "Export", user_seeds: "11".repeat(32) }, "InvalidCanonicalJson"],
    [{ type: "Export", user_seeds: [], extra: 1 }, "UnknownJsonField"],
    [{ type: "Export" }, "InvalidCanonicalJson"],
    [{ type: "Decrypt", user_seeds: [] }, "ReplyBindingMismatch"],
  ] as const) {
    answer(result);
    await expect(service.exportUserSeeds(owner), JSON.stringify(result)).rejects.toMatchObject({ code });
  }
});

it("sends no export when the owner returns no signature of its own", async () => {
  const { session, fetch } = fixture();
  const service = decryptionServiceFromSession(session);
  for (const signatures of [[], [{ [granteeAddress]: signatureBytes(new Uint8Array(64)) }]]) {
    const owner = { address: ownerAddress, signMessages: vi.fn(async () => signatures) };
    await expect(service.exportUserSeeds(owner)).rejects.toBeInstanceOf(Error);
    expect(owner.signMessages).toHaveBeenCalledOnce();
  }
  expect(fetch).not.toHaveBeenCalled();
});

it("checks the serialized request ceiling before asking for a signature or sending bytes", async () => {
  const { session, fetch } = fixture();
  const signMessages = vi.fn(async () => [{ [ownerAddress]: signatureBytes(new Uint8Array(64).fill(1)) }]);
  // Each ciphertext byte costs two hex characters in the request and four in its sealed envelope.
  const decrypt = (ciphertextBytes: number) =>
    exchange.executeServiceCall(
      session,
      {
        type: "Decrypt",
        owner: { address: ownerAddress, signMessages },
        items: [
          {
            ciphertext: "aa".repeat(ciphertextBytes),
            tag: "04".repeat(32),
            slot_index: "0",
            salt: "00".repeat(16),
            label: "Transfer",
          },
        ],
      },
      new AbortController().signal,
    );
  await expect(decrypt(MAX_ENCRYPTED_REQUEST_BYTES / 4)).rejects.toMatchObject({ code: "RequestTooLarge" });
  expect(signMessages).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();

  await expect(decrypt(MAX_ENCRYPTED_REQUEST_BYTES / 4 - 4096)).rejects.toMatchObject({ code: "OperationUnavailable" });
  expect(signMessages).toHaveBeenCalledOnce();
});

it("stops awaiting a cancelled owner approval and wipes the response key", async () => {
  const { session, fetch } = fixture();
  const scope = new AbortController();
  const responseKey = frameKeyPair("cancelled-response");
  const responseSecret = responseKey.secretKey;
  const generate = vi.spyOn(frame, "generateFrameKeyPair").mockReturnValueOnce(responseKey);
  const owner = {
    address: ownerAddress,
    signMessages: vi.fn(() => new Promise<never>(() => {})),
  };
  try {
    const pending = exchange.executeServiceCall(
      session,
      { type: "Decrypt", owner, items: [] },
      scope.signal,
    );
    const rejected = expect(pending).rejects.toThrow("owner cancelled");
    await vi.waitFor(() => expect(owner.signMessages).toHaveBeenCalledOnce());
    expect(owner.signMessages).toHaveBeenCalledWith(expect.any(Array), { abortSignal: scope.signal });
    scope.abort(new Error("owner cancelled"));
    await rejected;
    expect(fetch).not.toHaveBeenCalled();
    expect(responseSecret.every((byte) => byte === 0)).toBe(true);
  } finally {
    generate.mockRestore();
  }
});

it.each([undefined, 25])("bounds a stalled transport with client timeout %s", async (timeoutMs) => {
  vi.useFakeTimers();
  try {
    const { session } = fixture();
    const stalled = vi.fn(() => new Promise<Response>(() => {}));
    const service = decryptionServiceFromSession(
      { ...session, transport: { fetch: stalled } },
      timeoutMs,
    );
    for (const invalid of [0, -1, NaN, Infinity, 0.5, 2_147_483_648]) {
      await expect(service.encryptionKeys([recipient], { timeoutMs: invalid })).rejects.toThrow(
        "InvalidRequestTimeout",
      );
    }
    expect(stalled).not.toHaveBeenCalled();

    const rejected = expect(service.encryptionKeys([recipient])).rejects.toMatchObject({ name: "TimeoutError" });
    const shorter = expect(service.encryptionKeys([recipient], { timeoutMs: 10 })).rejects.toMatchObject({
      name: "TimeoutError",
    });
    await vi.advanceTimersByTimeAsync(10);
    await shorter;
    await vi.advanceTimersByTimeAsync((timeoutMs ?? 120_000) - 10);
    await rejected;
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["caller", "client"])("uses one %s deadline across all decrypt batches", async (source) => {
  const { session } = fixture();
  const owner = { address: ownerAddress, signMessages: vi.fn() };
  const secret = new Uint8Array(31).fill(5);
  const service = decryptionServiceFromSession(session, source === "client" ? 10 : undefined);
  const operation = vi.spyOn(exchange, "executeServiceCall");
  try {
    const keys = service.keys(owner);
    try {
      vi.useFakeTimers();
      operation
        .mockImplementationOnce(async () => {
          throw new DecryptionServiceError("RequestTooLarge");
        })
        .mockImplementationOnce(async () => {
          await new Promise<void>((resolve) => setTimeout(resolve, 6));
          return {
            type: "Decrypt",
            plaintexts: Array<string>(500).fill("01"),
            nullifier_secrets: [{ seed_version: 1, nullifier_secret: encodeLowerHex(secret) }],
          };
        })
        .mockImplementationOnce(async (_session, _operation, signal) =>
          awaitWithSignal(new Promise<never>(() => {}), signal),
        );
      const request = {
        ciphertext: Uint8Array.of(1),
        tag,
        salt: new Uint8Array(16),
        slotIndex: 0,
      };
      const pending = keys.decrypt(
        Array.from({ length: 1000 }, () => request),
        source === "caller" ? { timeoutMs: 10 } : undefined,
      );
      const rejected = expect(pending).rejects.toMatchObject({ name: "TimeoutError" });
      await vi.advanceTimersByTimeAsync(6);
      const calls = operation.mock.calls;
      const first = calls[1];
      const second = calls[2];
      expect(calls.map(([, call]) => (call.type === "Decrypt" ? call.items.length : 0))).toEqual([
        1000, 500, 500,
      ]);
      expect(second?.[2]).toBe(first?.[2]);
      expect(first?.[2].aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(4);
      await rejected;
      expect(first?.[2].aborted).toBe(true);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      keys.destroy();
    }
  } finally {
    operation.mockRestore();
    vi.useRealTimers();
  }
});

it("requires one hex plaintext per item in a decrypt reply", async () => {
  const { session } = fixture();
  const secret = new Uint8Array(31).fill(5);
  const operation = vi.spyOn(exchange, "executeServiceCall");
  const request = {
    ciphertext: Uint8Array.of(1),
    tag,
    salt: new Uint8Array(16),
    slotIndex: 0,
  };
  try {
    const keys = decryptionServiceFromSession(session).keys({ address: ownerAddress, signMessages: vi.fn() });
    const reply = (plaintexts: unknown) => {
      operation.mockResolvedValueOnce({
        type: "Decrypt",
        plaintexts: plaintexts as string[],
        nullifier_secrets: [{ seed_version: 1, nullifier_secret: encodeLowerHex(secret) }],
      });
      return keys.decrypt([request, request]);
    };
    try {
      await expect(reply(["01", "02"])).resolves.toEqual([Uint8Array.of(1), Uint8Array.of(2)]);
      for (const wrongCount of [[], ["01"], ["01", "02", "03"], "0102"]) {
        await expect(reply(wrongCount)).rejects.toMatchObject({ code: "ReplyBindingMismatch" });
      }
      await expect(reply(["01", "AB"])).rejects.toMatchObject({ code: "InvalidHex" });
    } finally {
      keys.destroy();
    }
  } finally {
    operation.mockRestore();
  }
});

it("signs the view-grant message the enclave rebuilds, only for a window of at most 30 minutes", async () => {
  // The vector `wire/tests/fixtures/mod.rs` pins for the Rust clients and the enclave.
  const vector = (JSON.parse(
    readFileSync(new URL("../../../../wire/fixtures/digests.json", import.meta.url), "utf8"),
  ) as { view_grant: { grant: ViewGrant; message: string } }).view_grant;
  const granter = address(vector.grant.owner);
  const signMessages = vi.fn(async (_messages: readonly SignableMessage[]) => [
    { [granter]: signatureBytes(new Uint8Array(64).fill(1)) },
  ]);
  const sign = (notBeforeMs: bigint, expiryMs: bigint) =>
    signViewGrant({ address: granter, signMessages }, {
      grantee: address(vector.grant.grantee),
      network: vector.grant.network,
      notBeforeMs,
      expiryMs,
    });
  const notBefore = BigInt(vector.grant.not_before_ms);
  const thirtyMinutes = 30n * 60n * 1000n;

  for (const span of [0n, -1n, thirtyMinutes + 1n]) {
    await expect(sign(notBefore, notBefore + span)).rejects.toMatchObject({ code: "ExpiredRequest" });
  }
  expect(signMessages).not.toHaveBeenCalled();

  expect(BigInt(vector.grant.expiry_ms)).toBe(notBefore + thirtyMinutes);
  await expect(sign(notBefore, notBefore + thirtyMinutes)).resolves.toEqual({
    ...vector.grant,
    signature: "00" + "01".repeat(64),
  });
  expect(encodeLowerHex(signMessages.mock.calls[0]![0][0]!.content)).toBe(vector.message);
});

it("rejects self-grants and invalid networks before signing a view grant", async () => {
  const signMessages = vi.fn();
  const owner = { address: ownerAddress, signMessages };
  await expect(
    signViewGrant(owner, {
      grantee: ownerAddress,
      network: "devnet",
      notBeforeMs: 1000n,
      expiryMs: 2000n,
    }),
  ).rejects.toMatchObject({ code: "InvalidSignature" });
  await expect(
    signViewGrant(owner, {
      grantee: granteeAddress,
      network: "testnet" as unknown as "devnet",
      notBeforeMs: 1000n,
      expiryMs: 2000n,
    }),
  ).rejects.toMatchObject({ code: "UnknownNetwork" });
  expect(signMessages).not.toHaveBeenCalled();
});

it("validates grant target fields before returning keys or prompting for a decrypt signature", async () => {
  const { session, fetch } = fixture();
  vi.spyOn(Date, "now").mockReturnValue(1000);
  const signMessages = vi.fn();
  const grantee = { address: granteeAddress, signMessages };
  const service = decryptionServiceFromSession(session);
  const baseGrant: ViewGrant = {
    owner: ownerAddress,
    grantee: granteeAddress,
    network: "devnet",
    not_before_ms: "500",
    expiry_ms: "5000",
    signature: "00".repeat(65),
  };

  for (const [patch, code] of [
    [{ owner: granteeAddress }, "InvalidSignature"],
    [{ grantee: ownerAddress }, "InvalidSignature"],
    [{ network: "mainnet" as const }, "NetworkMismatch"],
    [{ quorum_key_id: "quorum" }, "UnknownJsonField"],
    [{ quorum_key_epoch: "1" }, "UnknownJsonField"],
    [{ expiry_ms: "999" }, "ExpiredRequest"],
  ] as const) {
    const grant = { ...baseGrant, ...patch };
    expect(() => service.keys(grantee, { grant })).toThrow(expect.objectContaining({ code }));
    await expect(
      exchange.executeServiceCall(
        session,
        { type: "Decrypt", owner: grantee, items: [], grant },
        new AbortController().signal,
      ),
    ).rejects.toMatchObject({ code });
  }
  expect(signMessages).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
  vi.restoreAllMocks();
});

it("carries the owner's grant in a request the grantee signs", async () => {
  const { session, answer, fetch } = fixture();
  const service = decryptionServiceFromSession(session);
  const owner = keyPairSigner(6);
  const grantee = keyPairSigner(7);
  const now = BigInt(Date.now());
  const grant = await signViewGrant(owner, {
    grantee: grantee.address,
    network: "devnet",
    notBeforeMs: now - 1000n,
    expiryMs: now + 60_000n,
  });
  const { requests } = answer();
  const keys = service.keys(grantee, { grant });
  expect(fetch).not.toHaveBeenCalled();
  expect(await keys.nullifierSecrets()).toEqual([testUserSeed(owner.address).nullifierSecret()]);
  expect(requests[0]!.operation).toMatchObject({ type: "Decrypt", signer: grantee.address, items: [], grant });
  expect(grantee.signMessages).toHaveBeenCalledOnce();
  keys.destroy();
});
