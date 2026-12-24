import {
  address as solanaAddress,
  createSignableMessage,
  getAddressEncoder,
  type Address,
  type MessagePartialSigner,
} from "@solana/kit";

import { awaitWithSignal } from "../connection/http.js";
import { checkSignedRequestByteSize, sealedExchangeJson } from "../connection/operations.js";
import type { DecryptionServiceSession } from "../connection/session.js";
import { generateFrameKeyPair } from "../crypto/frame.js";
import { API_VERSION, OWNER_SIGNATURE_LEN } from "../wire/constants.js";
import { assertExactObjectKeys, decodeDecimalU64, encodeLowerHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  acceptViewGrantWindow,
  decryptMessage,
  encodeEd25519Signature,
  exportMessage,
  serviceRequestDigestAndSignedLen,
  type DecryptItem,
  type ServiceOperation,
  type ServiceRequest,
  type ServiceResult,
  type ViewGrant,
} from "../wire/protocol.js";
import type { NetworkTrust } from "../wire/trust.js";

const EMPTY_SIGNATURE = "00".repeat(OWNER_SIGNATURE_LEN);
const OPERATION_KINDS = {
  EncryptionKeys: "ServiceEncryptionKeys",
  Decrypt: "ServiceDecrypt",
  Export: "ServiceExport",
} as const;
const RESULT_KEYS = {
  EncryptionKeys: ["type", "salt", "keys"],
  Decrypt: ["type", "nullifier_secret", "plaintexts"],
  Export: ["type", "user_seed"],
} as const;

const addressEncoder = getAddressEncoder();

type DecryptCall = {
  readonly type: "Decrypt";
  readonly owner: MessagePartialSigner;
  readonly items: readonly DecryptItem[];
  readonly grant?: ViewGrant;
};

type ExportCall = { readonly type: "Export"; readonly owner: MessagePartialSigner };

type ServiceCall = Extract<ServiceOperation, { type: "EncryptionKeys" }> | DecryptCall | ExportCall;
type ServiceCallResult<T extends ServiceCall> = Extract<ServiceResult, { type: T["type"] }>;

/** `signer`'s Ed25519 signature over `message`, as the wire carries it: the scheme byte, then exactly 64 bytes. */
export async function signOffchainMessage(
  signer: MessagePartialSigner,
  message: Uint8Array,
  signal: AbortSignal,
): Promise<string> {
  const [signatures] = await awaitWithSignal(
    signer.signMessages([createSignableMessage(message)], { abortSignal: signal }),
    signal,
  );
  const signature = signatures?.[signer.address];
  if (signature === undefined) throw new DecryptionServiceError("InvalidSignature");
  return encodeEd25519Signature(signature);
}

/** Validates structural grant identity (`grantee`, distinct `owner`, valid Solana address). */
export function validateGrantIdentity(grant: ViewGrant, signerAddress: string): Address {
  if (grant.grantee !== signerAddress || grant.owner === grant.grantee) {
    throw new DecryptionServiceError("InvalidSignature");
  }
  return solanaAddress(grant.owner);
}

const VIEW_GRANT_KEYS = ["owner", "grantee", "network", "not_before_ms", "expiry_ms", "signature"] as const;

/** Validates a caller-supplied grant before fetching keys or signing a `Decrypt`. */
export function validateGrant(
  grant: ViewGrant,
  signerAddress: string,
  trust: NetworkTrust,
): void {
  assertExactObjectKeys(grant, VIEW_GRANT_KEYS, "InvalidCanonicalJson");
  validateGrantIdentity(grant, signerAddress);
  if (grant.network !== trust.network) {
    throw new DecryptionServiceError("NetworkMismatch");
  }
  acceptViewGrantWindow(
    decodeDecimalU64(grant.not_before_ms),
    decodeDecimalU64(grant.expiry_ms),
    BigInt(Date.now()),
  );
}

/** The operation of `call`, with a placeholder where its owner has yet to sign. */
function unsignedOperation(call: ServiceCall): ServiceOperation {
  switch (call.type) {
    case "EncryptionKeys":
      return call;
    case "Decrypt":
      return {
        type: "Decrypt",
        signer: call.owner.address,
        signature: EMPTY_SIGNATURE,
        items: call.items,
        ...(call.grant === undefined ? {} : { grant: call.grant }),
      };
    case "Export":
      return { type: "Export", owner: call.owner.address, signature: EMPTY_SIGNATURE };
  }
}

/** Builds the response key and checks the request ceiling before the owner signs a batch. */
export async function executeServiceCall<T extends ServiceCall>(
  session: DecryptionServiceSession,
  call: T,
  signal: AbortSignal,
): Promise<ServiceCallResult<T>> {
  signal.throwIfAborted();
  const { trust } = session;
  const responseKey = generateFrameKeyPair();
  try {
    if (call.type === "Decrypt" && call.grant) {
      validateGrant(call.grant, call.owner.address, trust);
    }
    const operation = unsignedOperation(call);
    let request: ServiceRequest = {
      version: API_VERSION,
      client_response_public_key: encodeLowerHex(responseKey.publicKey),
      operation,
    };
    const { digest: requestDigest, signedInnerBytes } = serviceRequestDigestAndSignedLen(request);
    checkSignedRequestByteSize(signedInnerBytes);
    if (call.type !== "EncryptionKeys") {
      const messageFor = call.type === "Decrypt" ? decryptMessage : exportMessage;
      const message = messageFor(
        new Uint8Array(addressEncoder.encode(call.owner.address)),
        trust.network,
        requestDigest,
      );
      signal.throwIfAborted();
      const signature = await signOffchainMessage(call.owner, message, signal);
      request = { ...request, operation: { ...operation, signature } as ServiceOperation };
    }

    const result = await sealedExchangeJson<ServiceResult>(
      session,
      {
        request,
        requestDigest,
        responseSecret: responseKey.secretKey,
        operation: OPERATION_KINDS[call.type],
      },
      RESULT_KEYS[call.type],
      signal,
    );
    if (result.type !== call.type) throw new DecryptionServiceError("ReplyBindingMismatch");
    return result as ServiceCallResult<T>;
  } finally {
    responseKey.secretKey.fill(0);
  }
}
