import { p256 } from "@noble/curves/p256";
import {
  address as solanaAddress,
  createSignableMessage,
  getAddressEncoder,
  type Address,
  type MessagePartialSigner,
} from "@solana/kit";

import { awaitWithSignal } from "../connection/http.js";
import { checkSignedRequestByteSize, sealedExchangeJson } from "../connection/operations.js";
import type { DecryptionServiceSession, ServiceTarget } from "../connection/session.js";
import { API_VERSION, ED25519_SIGNATURE_LEN, SHA256_LEN } from "../wire/constants.js";
import { decodeDecimalU64, encodeLowerHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  acceptViewGrantWindow,
  decryptMessage,
  serviceRequestDigestAndSignedLen,
  type DecryptItem,
  type ServiceOperation,
  type ServiceRequest,
  type ServiceResult,
  type ViewGrant,
} from "../wire/protocol.js";

const EMPTY_SIGNATURE = "00".repeat(ED25519_SIGNATURE_LEN);
const OPERATION_KINDS = { PublicKeys: "ServicePublicKeys", Decrypt: "ServiceDecrypt" } as const;
const RESULT_KEYS = {
  PublicKeys: ["type", "viewing_public_key", "nullifier_public_key"],
  Decrypt: ["type", "nullifier_secret", "plaintexts"],
} as const;

const addressEncoder = getAddressEncoder();

type DecryptCall = {
  readonly type: "Decrypt";
  readonly owner: MessagePartialSigner;
  readonly items: readonly DecryptItem[];
  readonly grant?: ViewGrant;
};

type ServiceCall = Extract<ServiceOperation, { type: "PublicKeys" }> | DecryptCall;
type ServiceCallResult<T extends ServiceCall> = Extract<ServiceResult, { type: T["type"] }>;

/** Requests an Ed25519 signature over `message` from `signer` and enforces its exact byte length. */
export async function signOffchainMessage(
  signer: MessagePartialSigner,
  message: Uint8Array,
  signal: AbortSignal,
): Promise<Uint8Array> {
  const [signatures] = await awaitWithSignal(
    signer.signMessages([createSignableMessage(message)], { abortSignal: signal }),
    signal,
  );
  const signature = signatures?.[signer.address];
  if (signature?.length !== ED25519_SIGNATURE_LEN) {
    throw new DecryptionServiceError("InvalidSignature");
  }
  return signature;
}

/** Validates structural grant identity (`grantee`, distinct `owner`, valid Solana address). */
export function validateGrantIdentity(grant: ViewGrant, signerAddress: string): Address {
  if (grant.grantee !== signerAddress || grant.owner === grant.grantee) {
    throw new DecryptionServiceError("InvalidSignature");
  }
  return solanaAddress(grant.owner);
}

/** Validates a caller-supplied grant before fetching keys or signing a `Decrypt`. */
export function validateGrantForTarget(
  grant: ViewGrant,
  signerAddress: string,
  target: ServiceTarget,
  nowMs: bigint,
): void {
  validateGrantIdentity(grant, signerAddress);
  if (grant.network !== target.network) {
    throw new DecryptionServiceError("NetworkMismatch");
  }
  if (grant.quorum_key_id !== target.quorumKeyId) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  if (grant.quorum_key_epoch !== target.quorumKeyEpoch) {
    throw new DecryptionServiceError("QuorumKeyEpochMismatch");
  }
  acceptViewGrantWindow(
    decodeDecimalU64(grant.not_before_ms),
    decodeDecimalU64(grant.expiry_ms),
    nowMs,
  );
}

/** Check the pin's window and allowed operations, and build the response key, before the owner signs a batch. */
export async function executeServiceCall<T extends ServiceCall>(
  session: DecryptionServiceSession,
  call: T,
  signal: AbortSignal,
): Promise<ServiceCallResult<T>> {
  signal.throwIfAborted();
  const target = await session.currentTarget(signal);
  session.requirePolicyWindow();
  if (!target.allowedOperations.includes(OPERATION_KINDS[call.type])) {
    throw new DecryptionServiceError("ReleaseBindingMismatch");
  }
  const responseSecret = p256.utils.randomPrivateKey();
  try {
    if (call.type === "Decrypt" && call.grant) {
      validateGrantForTarget(call.grant, call.owner.address, target, session.nowMs());
    }
    const { owner, operation } = call.type === "Decrypt"
      ? {
          owner: call.owner,
          operation: {
            type: "Decrypt" as const,
            signer: call.owner.address,
            signature: EMPTY_SIGNATURE,
            items: call.items,
            ...(call.grant === undefined ? {} : { grant: call.grant }),
          },
        }
      : { owner: undefined, operation: call };
    let request: ServiceRequest = {
      version: API_VERSION,
      request_id: encodeLowerHex(crypto.getRandomValues(new Uint8Array(SHA256_LEN))),
      quorum_key_id: target.quorumKeyId,
      quorum_key_epoch: target.quorumKeyEpoch,
      client_response_public_key: encodeLowerHex(p256.getPublicKey(responseSecret, false)),
      operation,
    };
    const { digest: requestDigest, signedInnerBytes } = serviceRequestDigestAndSignedLen(request);
    checkSignedRequestByteSize(target, signedInnerBytes);
    if (owner) {
      const message = decryptMessage(
        new Uint8Array(addressEncoder.encode(operation.signer)),
        target.network,
        requestDigest,
      );
      signal.throwIfAborted();
      const signature = await signOffchainMessage(owner, message, signal);
      request = { ...request, operation: { ...operation, signature: encodeLowerHex(signature) } };
    }

    session.requirePolicyWindow();
    const result = await sealedExchangeJson<ServiceResult>(
      session,
      target,
      {
        request,
        requestDigest,
        responseSecret,
        operation: OPERATION_KINDS[call.type],
      },
      RESULT_KEYS[call.type],
      signal,
    );
    if (result.type !== call.type) throw new DecryptionServiceError("ReleaseBindingMismatch");
    return result as ServiceCallResult<T>;
  } finally {
    responseSecret.fill(0);
  }
}
