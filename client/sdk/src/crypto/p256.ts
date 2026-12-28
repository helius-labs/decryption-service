import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha2";
import {
  QOS_P256_PUBLIC_LEN,
  RAW_P256_SIGNATURE_LEN,
  SEC1_COMPRESSED_LEN,
  SEC1_UNCOMPRESSED_LEN,
} from "../wire/constants.js";
import { DecryptionServiceError } from "../wire/error.js";

export function parseUncompressedSec1(bytes: Uint8Array): Uint8Array {
  if (bytes.length === SEC1_COMPRESSED_LEN && (bytes[0] === 0x02 || bytes[0] === 0x03)) {
    throw new DecryptionServiceError("CompressedKeyRejected");
  }
  if (bytes.length !== SEC1_UNCOMPRESSED_LEN || bytes[0] !== 0x04) {
    throw new DecryptionServiceError("InvalidPublicKey");
  }
  try {
    p256.ProjectivePoint.fromHex(bytes);
  } catch {
    throw new DecryptionServiceError("InvalidPublicKey");
  }
  return bytes;
}

type QosP256Public = {
  readonly encryption: Uint8Array;
  readonly signing: Uint8Array;
};

/** Splits a 130-byte QOS public key into its encryption and signing points. */
export function parseQosP256Public(bytes: Uint8Array): QosP256Public {
  if (bytes.length !== QOS_P256_PUBLIC_LEN) {
    throw new DecryptionServiceError("InvalidPublicKey");
  }
  return {
    encryption: parseUncompressedSec1(bytes.subarray(0, SEC1_UNCOMPRESSED_LEN)),
    signing: parseUncompressedSec1(bytes.subarray(SEC1_UNCOMPRESSED_LEN)),
  };
}

function parseRawLowS(signature: Uint8Array) {
  if (signature.length !== RAW_P256_SIGNATURE_LEN) {
    if (signature.length > 0 && signature[0] === 0x30) {
      throw new DecryptionServiceError("DerSignatureRejected");
    }
    throw new DecryptionServiceError("InvalidSignature");
  }
  let sig;
  try {
    sig = p256.Signature.fromCompact(signature);
  } catch {
    throw new DecryptionServiceError("InvalidSignature");
  }
  if (sig.hasHighS()) {
    throw new DecryptionServiceError("HighSSignature");
  }
  return sig;
}

export function verifyP256Prehash(
  publicSec1: Uint8Array,
  digest: Uint8Array,
  signature: Uint8Array,
): void {
  parseUncompressedSec1(publicSec1);
  const sig = parseRawLowS(signature);
  if (!p256.verify(sig, digest, publicSec1, { prehash: false })) {
    throw new DecryptionServiceError("InvalidSignature");
  }
}

export function verifyP256Message(
  publicSec1: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): void {
  verifyP256Prehash(publicSec1, sha256(message), signature);
}
