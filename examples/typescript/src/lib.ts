import { readFileSync } from "node:fs";

import { ViewingKey, type DecryptRequest } from "@heliuslabs/spr";
import { randomSalt, type X25519PublicKey } from "@heliuslabs/spr/keypair";
import { generateKeyPairSigner, type KeyPairSigner } from "@solana/kit";
import {
  createDecryptionService,
  type DecryptionService,
  type DecryptionServiceConfig,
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
  return createDecryptionService({
    network: "devnet",
    endpoint: new URL(required("SPR_E2E_ENDPOINT")),
    apiKey,
    release: JSON.parse(readFileSync(required("SPR_E2E_RELEASE_PIN"), "utf8")) as NonNullable<
      DecryptionServiceConfig["release"]
    >,
  });
}

export async function owner(): Promise<KeyPairSigner> {
  return generateKeyPairSigner();
}

export function lowerHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** One transfer UTXO encrypted to the service viewing key. */
export function utxoFor(viewingPublicKey: X25519PublicKey, plaintext: Uint8Array, slot: number): DecryptRequest {
  const sender = ViewingKey.generate();
  try {
    const salt = randomSalt();
    return {
      ciphertext: sender.encryptSlot(viewingPublicKey, plaintext, salt, slot),
      viewingPublicKey,
      txViewingPublicKey: sender.publicKey(),
      salt,
      slotIndex: slot,
      label: "transfer",
    };
  } finally {
    sender.destroy();
  }
}

export function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
