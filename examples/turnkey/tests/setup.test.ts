// Covers INV-30 (network, credential, and trust checks before any request).

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { setup } from "../setup.js";

const OWNER = "11111111111111111111111111111111";

function setEnv(t: TestContext, values: Record<string, string | undefined>): void {
  for (const [name, value] of Object.entries(values)) {
    const previous = process.env[name];
    t.after(() => {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    });
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
}

test("the demonstration refuses mainnet before contacting any service", async (t) => {
  setEnv(t, { SPR_NETWORK: "mainnet" });
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("unexpected network request"));
  await assert.rejects(setup(), /limited to devnet/);
  assert.equal(fetch.mock.callCount(), 0);
});

const credentials = {
  SPR_NETWORK: "devnet",
  TURNKEY_ORGANIZATION_ID: "organization",
  TURNKEY_API_PUBLIC_KEY: "public",
  TURNKEY_API_PRIVATE_KEY: "private",
  TURNKEY_SOLANA_ADDRESS: OWNER,
  DECRYPTION_SERVICE_URL: "https://gate.example/",
  DECRYPTION_SERVICE_API_KEY: undefined,
  API_KEY: "key",
};

test("setup names each missing credential before contacting any service", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("unexpected network request"));
  for (const name of [
    "TURNKEY_ORGANIZATION_ID",
    "TURNKEY_API_PUBLIC_KEY",
    "TURNKEY_API_PRIVATE_KEY",
    "TURNKEY_SOLANA_ADDRESS",
    "DECRYPTION_SERVICE_URL",
    "API_KEY",
  ]) {
    setEnv(t, { ...credentials, [name]: undefined });
    await assert.rejects(setup(), new RegExp(`set ${name}$`));
  }
  assert.equal(fetch.mock.callCount(), 0);
});

test("setup takes the deployment's trust from a file and checks it before contacting any service", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", () => assert.fail("unexpected network request"));
  const directory = await mkdtemp(join(tmpdir(), "turnkey-example-"));
  t.after(() => rm(directory, { recursive: true }));
  const path = join(directory, "trust.json");
  const { valid } = JSON.parse(
    await readFile(new URL("../../../wire/fixtures/trust.json", import.meta.url), "utf8"),
  ) as { valid: Record<string, unknown> };
  setEnv(t, { ...credentials, DECRYPTION_SERVICE_TRUST: path });

  await writeFile(path, JSON.stringify({ ...valid, network: "devnet" }));
  assert.equal((await setup()).owner.address, OWNER);
  await writeFile(path, JSON.stringify({ ...valid, network: "devnet", requestPublicKey: "" }));
  await assert.rejects(setup(), { code: "TrustInvalid" });
  assert.equal(fetch.mock.callCount(), 0);
});
