import { ShieldedAddress, ShieldedPublicKey, type Bytes32 } from "@heliuslabs/spr";
import { X25519PublicKey, type Bytes31 } from "@heliuslabs/spr/keypair";
import { getAddressEncoder, type Address, type MessagePartialSigner } from "@solana/kit";

import {
  requestScope,
  type DecryptionServiceRequestOptions,
  type DecryptionServiceTransport,
} from "../connection/http.js";
import { createAttestedSession, type DecryptionServiceSession } from "../connection/session.js";
import {
  NULLIFIER_SECRET_LEN,
  SHA256_LEN,
  X25519_PUBLIC_KEY_LEN,
} from "../wire/constants.js";
import { decodeLowerHex, encodeLowerHex, requireHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  acceptViewGrantWindow,
  requireNetwork,
  viewGrantDigest,
  viewGrantMessage,
  viewGrantWire,
  type DecryptItem,
  type Network,
  type ViewGrant,
} from "../wire/protocol.js";
import { trustFor, type NetworkTrust } from "../wire/trust.js";
import {
  executeServiceCall,
  signOffchainMessage,
  validateGrantForTarget,
  validateGrantIdentity,
} from "./exchange.js";
import {
  batched,
  checkHexList,
  ServiceKeys,
  type DecryptionServiceKeys,
  type OpenedUtxos,
} from "./keys.js";

const addressEncoder = getAddressEncoder();

/** Posts `/v1/decryption/operations`. Every reply carries that replica's Boot Proof. */
export type DecryptionServiceConfig = {
  readonly network: Network;
  readonly endpoint: URL;
  /** Sent as `x-api-key`. */
  readonly apiKey: string;
  /** Replaces the trust this package pins for `network`, for tests and custom deployments. */
  readonly trust?: NetworkTrust;
  readonly transport?: DecryptionServiceTransport;
  readonly requestTimeoutMs?: number;
};

export type DecryptionService = {
  /** The shielded address a sender pays `owner` at before `owner` registers a wallet. */
  address(owner: Address, options?: DecryptionServiceRequestOptions): Promise<ShieldedAddress>;
  /**
   * Shielded keys for this service. `signer` is the owner, or a grantee named by `options.grant`.
   * Fetches the public keys only. The signer authorizes each later Decrypt, and the first one
   * also returns the nullifier secret.
   */
  keys(
    signer: MessagePartialSigner,
    options?: DecryptionServiceRequestOptions & { readonly grant?: ViewGrant },
  ): Promise<DecryptionServiceKeys>;
};

/** The owner signs a 30-minute view grant for `grantee` on this Quorum key. */
export async function signViewGrant(
  owner: MessagePartialSigner,
  input: {
    readonly grantee: Address;
    readonly network: Network;
    readonly quorumKeyId: string;
    readonly quorumKeyEpoch: bigint;
    readonly notBeforeMs: bigint;
    readonly expiryMs: bigint;
  },
  options?: DecryptionServiceRequestOptions,
): Promise<ViewGrant> {
  const network = requireNetwork(input.network);
  if (input.grantee === owner.address) {
    throw new DecryptionServiceError("InvalidSignature");
  }
  acceptViewGrantWindow(input.notBeforeMs, input.expiryMs, input.notBeforeMs);
  const unsigned = viewGrantWire({ ...input, network, owner: owner.address });
  const message = viewGrantMessage(
    new Uint8Array(addressEncoder.encode(owner.address)),
    viewGrantDigest(unsigned),
  );
  const scope = requestScope(options);
  try {
    const signature = await signOffchainMessage(owner, message, scope.signal);
    return { ...unsigned, signature: encodeLowerHex(signature) };
  } finally {
    scope.dispose();
  }
}

export function decryptionServiceFromSession(
  session: DecryptionServiceSession,
  requestTimeoutMs?: number,
): DecryptionService {
  async function withinRequest<T>(
    options: DecryptionServiceRequestOptions | undefined,
    run: (signal: AbortSignal) => Promise<T>,
  ): Promise<T> {
    const scope = requestScope(options, requestTimeoutMs);
    try {
      return await run(scope.signal);
    } finally {
      scope.dispose();
    }
  }

  async function address(owner: Address, signal: AbortSignal): Promise<ShieldedAddress> {
    const keys = await executeServiceCall(
      session,
      { type: "PublicKeys", address: owner },
      signal,
    );
    return ShieldedAddress.fromPublicKeys(
      ShieldedPublicKey.fromEd25519(new Uint8Array(addressEncoder.encode(owner)) as Bytes32),
      requireHex(keys.nullifier_public_key, SHA256_LEN) as Bytes32,
      X25519PublicKey.fromBytes(requireHex(keys.viewing_public_key, X25519_PUBLIC_KEY_LEN)),
    );
  }

  async function decryptItems(
    signer: MessagePartialSigner,
    items: readonly DecryptItem[],
    signal: AbortSignal,
    grant: ViewGrant | undefined,
  ): Promise<OpenedUtxos> {
    let secret: Bytes31 | undefined;
    try {
      const take = async (batch: readonly DecryptItem[]): Promise<readonly Uint8Array[]> => {
        const result = await executeServiceCall(
          session,
          {
            type: "Decrypt",
            owner: signer,
            items: batch,
            ...(grant === undefined ? {} : { grant }),
          },
          signal,
        );
        checkHexList(result.plaintexts, batch.length);
        const next = requireHex(result.nullifier_secret, NULLIFIER_SECRET_LEN) as Bytes31;
        secret?.fill(0);
        secret = next;
        return result.plaintexts.map((plaintext) => decodeLowerHex(plaintext));
      };
      const plaintexts = items.length === 0 ? await take([]) : await batched(items, take);
      if (secret === undefined) throw new DecryptionServiceError("ReleaseBindingMismatch");
      const nullifierSecret = secret;
      secret = undefined;
      return { plaintexts, nullifierSecret };
    } finally {
      secret?.fill(0);
    }
  }

  return {
    address(owner, options) {
      return withinRequest(options, (signal) => address(owner, signal));
    },
    keys(signer, options) {
      return withinRequest(options, async (signal) => {
        const grant = options?.grant;
        let owner: Address = signer.address;
        if (grant !== undefined) {
          owner = validateGrantIdentity(grant, signer.address);
          validateGrantForTarget(grant, signer.address, session.trust);
        }
        const shielded = await address(owner, signal);
        return new ServiceKeys(shielded, (items, context) =>
          withinRequest(context, (batchSignal) => decryptItems(signer, items, batchSignal, grant)),
        );
      });
    },
  };
}

/**
 * `keys` and `decrypt` against `config.endpoint`. Each request names the Quorum
 * key in the pinned trust, posts `POST /v1/decryption/operations`, and checks that
 * reply's Boot Proof together with its App Proof before opening the result.
 */
export function createDecryptionService(
  config: DecryptionServiceConfig,
): DecryptionService {
  const endpoint = new URL(config.endpoint);
  if (
    endpoint.protocol !== "https:" ||
    endpoint.username !== "" ||
    endpoint.password !== "" ||
    endpoint.search !== "" ||
    endpoint.hash !== "" ||
    (endpoint.pathname !== "/" && endpoint.pathname !== "") ||
    !config.apiKey.trim()
  ) {
    throw new DecryptionServiceError("InvalidServiceConfig");
  }
  return decryptionServiceFromSession(
    createAttestedSession({
      endpoint,
      apiKey: config.apiKey,
      trust: trustFor(requireNetwork(config.network), config.trust),
      ...(config.transport === undefined ? {} : { transport: config.transport }),
    }),
    config.requestTimeoutMs,
  );
}
