import { readFileSync } from "node:fs";

import { generateKeyPairSigner, type Address, type KeyPairSigner } from "@solana/kit";
import {
  createDecryptionService,
  encryptUtxo,
  type DecryptionService,
  type EncryptedUtxo,
  type NetworkTrust,
} from "@heliuslabs/spr-decryption-service";

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") {
    console.error(`Set ${name}`);
    process.exit(1);
  }
  return value;
}

export function hostedService(): DecryptionService {
  const apiKey = process.env["HELIUS_API_KEY"] ?? process.env["API_KEY"];
  if (apiKey === undefined || apiKey === "") {
    console.error("Set HELIUS_API_KEY or API_KEY");
    process.exit(1);
  }
  const trustPath = process.env["SPR_E2E_TRUST"];
  return createDecryptionService({
    network: "devnet",
    endpoint: new URL(required("SPR_E2E_ENDPOINT")),
    apiKey,
    ...(trustPath ? { trust: JSON.parse(readFileSync(trustPath, "utf8")) as NetworkTrust } : {}),
  });
}

export async function owner(): Promise<KeyPairSigner> {
  return generateKeyPairSigner();
}

/** Encrypts each plaintext to `address`, as a sender does, under one issued key and a slot each. */
export async function utxosFor(
  service: DecryptionService,
  address: Address,
  plaintexts: readonly Uint8Array[],
): Promise<EncryptedUtxo[]> {
  const tag = crypto.getRandomValues(new Uint8Array(32));
  const { salt, keys } = await service.encryptionKeys([{ address, tag }]);
  const { utxoKey } = keys[0]!;
  try {
    return plaintexts.map((plaintext, slotIndex) => ({
      ciphertext: encryptUtxo(plaintext, { utxoKey, salt, slotIndex }),
      tag,
      salt,
      slotIndex,
    }));
  } finally {
    utxoKey.fill(0);
  }
}

export function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
