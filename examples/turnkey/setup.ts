import "dotenv/config";

import { readFile } from "node:fs/promises";

import {
  createDecryptionService,
  type DecryptionService,
  type NetworkTrust,
} from "@heliuslabs/spr-decryption-service";

import { turnkeyClient, turnkeySigner, type OwnerSigner } from "./turnkey.js";

function env(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`set ${name}`);
  return value;
}

export async function setup(): Promise<{ service: DecryptionService; owner: OwnerSigner }> {
  const network = process.env["SPR_NETWORK"]?.trim() || "devnet";
  if (network !== "devnet") throw new Error("the example is limited to devnet");

  const owner = turnkeySigner(
    turnkeyClient(env("TURNKEY_ORGANIZATION_ID"), env("TURNKEY_API_PUBLIC_KEY"), env("TURNKEY_API_PRIVATE_KEY")),
    env("TURNKEY_SOLANA_ADDRESS"),
  );
  const trustPath = process.env["DECRYPTION_SERVICE_TRUST"]?.trim();
  const service = createDecryptionService({
    network,
    endpoint: new URL(env("DECRYPTION_SERVICE_URL")),
    apiKey: process.env["DECRYPTION_SERVICE_API_KEY"]?.trim() || env("API_KEY"),
    ...(trustPath ? { trust: JSON.parse(await readFile(trustPath, "utf8")) as NetworkTrust } : {}),
  });
  return { service, owner };
}
