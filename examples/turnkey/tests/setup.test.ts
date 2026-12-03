// Covers INV-30 (RPC genesis preflight validation before credential loading).

import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";

import { setup } from "../setup.js";

const MAINNET = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const DEVNET = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
const OTHER = "11111111111111111111111111111111";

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

const cases = [
  { name: "rejects mainnet genesis on hosted devnet", genesis: MAINNET, error: /requires a Solana devnet RPC/ },
  { name: "rejects unexpected genesis on hosted devnet", genesis: OTHER, error: /requires a Solana devnet RPC/ },
  { name: "accepts hosted devnet genesis before loading Turnkey credentials", genesis: DEVNET, error: /set TURNKEY_ORGANIZATION_ID/ },
];

for (const { name, genesis, error } of cases) {
  test(name, async (t) => {
    const rpc = "https://rpc.example/";
    setEnv(t, {
      SPR_NETWORK: "devnet",
      EXAMPLE_ACCEPT_PUBLIC_RECIPIENT: "1",
      ZOLANA_ENDPOINT: rpc,
      ZOLANA_INDEXER_URL: "https://indexer.example/",
      ZOLANA_PROVER_URL: "https://prover.example/",
      TURNKEY_ORGANIZATION_ID: undefined,
    });
    const fetch = t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(String(input), rpc);
      const body = JSON.parse(String(init?.body)) as { method: string; id: unknown };
      assert.equal(body.method, "getGenesisHash");
      return Response.json({ jsonrpc: "2.0", id: body.id, result: genesis });
    });

    await assert.rejects(setup(), error);
    assert.equal(fetch.mock.callCount(), 1);
  });
}
