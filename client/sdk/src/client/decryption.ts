import { getAddressEncoder, type Address, type MessagePartialSigner } from "@solana/kit";

import {
  requestScope,
  type DecryptionServiceRequestOptions,
  type DecryptionServiceTransport,
} from "../connection/http.js";
import { createAttestedSession, type DecryptionServiceSession } from "../connection/session.js";
import { requireBytes, UserSeed, type NullifierSecret } from "../crypto/user-keys.js";
import {
  MAX_KEY_RECIPIENTS,
  NULLIFIER_SECRET_LEN,
  SALT_LEN,
  TAG_LEN,
  USER_SEED_LEN,
  UTXO_KEY_LEN,
} from "../wire/constants.js";
import { assertExactObjectKeys, decodeLowerHex, encodeLowerHex, requireHex } from "../wire/encoding.js";
import { DecryptionServiceError } from "../wire/error.js";
import {
  acceptViewGrantWindow,
  requireNetwork,
  viewGrantDigest,
  viewGrantMessage,
  viewGrantWire,
  type DecryptItem,
  type KeyRecipient,
  type Network,
  type ViewGrant,
} from "../wire/protocol.js";
import { trustFor, type NetworkTrust } from "../wire/trust.js";
import {
  executeServiceCall,
  signOffchainMessage,
  validateGrant,
} from "./exchange.js";
import {
  batched,
  checkHexList,
  ServiceKeys,
  wipe,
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

/** An address to send to, and the sender's 32-byte owner tag. */
export type EncryptionKeyRecipient = {
  readonly address: Address;
  readonly tag: Uint8Array;
};

/** The keys of one send. The caller wipes each `utxoKey`. */
export type EncryptionKeys = {
  /** 16 bytes, published as the transaction's salt. The first is the seed version. */
  readonly salt: Uint8Array;
  /** In the order of the recipients. */
  readonly keys: readonly {
    /** Encrypts the UTXOs of this recipient with `encryptUtxo`. */
    readonly utxoKey: Uint8Array;
    readonly nullifierPublicKey: Uint8Array;
  }[];
};

export type DecryptionService = {
  /**
   * One UTXO key per recipient, under a salt the service draws. The service does not return a key
   * twice: use one reply for one transaction, and request again to rebuild it. At most 16
   * recipients, with no address and tag repeated.
   */
  encryptionKeys(
    recipients: readonly EncryptionKeyRecipient[],
    options?: DecryptionServiceRequestOptions,
  ): Promise<EncryptionKeys>;
  /**
   * Keys that read an address's UTXOs. `signer` is the owner, or a grantee named by `options.grant`.
   * Sends nothing. The signer authorizes each later Decrypt, and the first one also returns the
   * nullifier secrets.
   */
  keys(signer: MessagePartialSigner, options?: { readonly grant?: ViewGrant }): DecryptionServiceKeys;
  /**
   * The owner's user seeds, one per seed version, which read and encrypt the address's UTXOs
   * without the service. An export cannot be revoked, and a grantee cannot make one.
   */
  exportUserSeeds(
    owner: MessagePartialSigner,
    options?: DecryptionServiceRequestOptions,
  ): Promise<readonly UserSeed[]>;
};

/** The owner signs a view grant of at most 30 minutes for `grantee` on `network`. */
export async function signViewGrant(
  owner: MessagePartialSigner,
  input: {
    readonly grantee: Address;
    readonly network: Network;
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
    return { ...unsigned, signature: await signOffchainMessage(owner, message, scope.signal) };
  } finally {
    scope.dispose();
  }
}

/** The enclave's own recipient checks, so a bad list costs no request. */
function keyRecipients(recipients: readonly EncryptionKeyRecipient[]): KeyRecipient[] {
  const wire = recipients.map(({ address, tag }) => ({
    address,
    tag: encodeLowerHex(requireBytes(tag, TAG_LEN, "InvalidRecipients")),
  }));
  if (
    wire.length === 0 ||
    wire.length > MAX_KEY_RECIPIENTS ||
    new Set(wire.map(({ address, tag }) => `${address}/${tag}`)).size !== wire.length
  ) {
    throw new DecryptionServiceError("InvalidRecipients");
  }
  return wire;
}

/** A reply's `user_seeds` or `nullifier_secrets`: the hex `name` of each seed version. */
function bySeedVersion<T>(
  items: unknown,
  name: string,
  length: number,
  build: (seedVersion: number, secret: Uint8Array) => T,
): T[] {
  if (!Array.isArray(items)) throw new DecryptionServiceError("InvalidCanonicalJson");
  return items.map((item) => {
    assertExactObjectKeys(item, ["seed_version", name], "InvalidCanonicalJson");
    if (!Number.isInteger(item.seed_version)) throw new DecryptionServiceError("InvalidCanonicalJson");
    return build(item.seed_version, requireHex(item[name], length));
  });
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

  async function encryptionKeys(
    recipients: readonly KeyRecipient[],
    signal: AbortSignal,
  ): Promise<EncryptionKeys> {
    const result = await executeServiceCall(session, { type: "EncryptionKeys", recipients }, signal);
    if (!Array.isArray(result.keys) || result.keys.length !== recipients.length) {
      throw new DecryptionServiceError("ReplyBindingMismatch");
    }
    return {
      salt: requireHex(result.salt, SALT_LEN),
      keys: result.keys.map((keys) => {
        assertExactObjectKeys(keys, ["utxo_key", "nullifier_public_key"], "InvalidCanonicalJson");
        return {
          utxoKey: requireHex(keys.utxo_key, UTXO_KEY_LEN),
          nullifierPublicKey: requireHex(keys.nullifier_public_key, 32),
        };
      }),
    };
  }

  async function exportUserSeeds(owner: MessagePartialSigner, signal: AbortSignal): Promise<UserSeed[]> {
    const result = await executeServiceCall(session, { type: "Export", owner }, signal);
    return bySeedVersion(result.user_seeds, "user_seed", USER_SEED_LEN, (seedVersion, bytes) => {
      const seed = UserSeed.fromBytes(seedVersion, bytes);
      bytes.fill(0);
      return seed;
    });
  }

  async function decryptItems(
    signer: MessagePartialSigner,
    items: readonly DecryptItem[],
    signal: AbortSignal,
    grant: ViewGrant | undefined,
  ): Promise<OpenedUtxos> {
    let nullifierSecrets: readonly NullifierSecret[] = [];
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
        wipe(nullifierSecrets);
        nullifierSecrets = bySeedVersion(
          result.nullifier_secrets,
          "nullifier_secret",
          NULLIFIER_SECRET_LEN,
          (seedVersion, nullifierSecret) => ({ seedVersion, nullifierSecret }),
        );
        return result.plaintexts.map((plaintext) => decodeLowerHex(plaintext));
      };
      const plaintexts = items.length === 0 ? await take([]) : await batched(items, take);
      return { plaintexts, nullifierSecrets };
    } catch (error) {
      wipe(nullifierSecrets);
      throw error;
    }
  }

  return {
    async encryptionKeys(recipients, options) {
      const wire = keyRecipients(recipients);
      return withinRequest(options, (signal) => encryptionKeys(wire, signal));
    },
    keys(signer, options) {
      const grant = options?.grant;
      if (grant !== undefined) validateGrant(grant, signer.address, session.trust);
      return new ServiceKeys((items, requestOptions) =>
        withinRequest(requestOptions, (signal) => decryptItems(signer, items, signal, grant)),
      );
    },
    exportUserSeeds(owner, options) {
      return withinRequest(options, (signal) => exportUserSeeds(owner, signal));
    },
  };
}

/**
 * The service at `config.endpoint`. Each call encrypts its request to the request key in the
 * pinned trust, posts it to `POST /v1/decryption/operations`, and checks that reply's Boot Proof
 * together with its App Proof before opening the result.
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
