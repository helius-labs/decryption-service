import { awaitWithSignal } from "./request.js";
import {
  connectAndVerifyTvc,
  type ConnectedTvcRuntime,
  type DecryptionServiceConnectionConfig,
} from "./connect.js";
import { createPolicyStore, type PolicyStore } from "./policy.js";

/**
 * The client's one verified connection, made on first use. Verification runs
 * again once the release policy's validity window no longer holds, and after
 * `forget` or `reset`; nothing else replaces it.
 */
export type DecryptionServiceSession = {
  /** The verified connection, verifying first when there is none or it no longer holds. */
  context(signal: AbortSignal): Promise<ConnectedTvcRuntime>;
  /** Drops `context` if it is still the current one, so the next call verifies again. */
  forget(context: ConnectedTvcRuntime): void;
  /** Drops the current connection and any verification in flight, so the next call verifies anew. */
  reset(): void;
};

/** Whether the connection's release policy is still in force and not due for a CDN refresh. */
function holds(context: ConnectedTvcRuntime): boolean {
  if (context.isPolicyStale?.()) return false;
  const now = context.nowMs();
  return now >= context.releasePolicyValidFromMs && now <= context.releasePolicyExpiresAtMs;
}

export function sessionFromConnector(
  connect: (signal: AbortSignal) => Promise<ConnectedTvcRuntime>,
): DecryptionServiceSession {
  let active: ConnectedTvcRuntime | null = null;
  type Flight = { controller: AbortController; promise: Promise<ConnectedTvcRuntime>; users: number };
  let pending: Flight | null = null;

  return {
    async context(signal): Promise<ConnectedTvcRuntime> {
      let flight: Flight | undefined;
      try {
        signal.throwIfAborted();
        if (active && holds(active)) return active;
        active = null;
        if (!pending) {
          const controller = new AbortController();
          const current: Flight = { controller, users: 0, promise: Promise.resolve().then(async () => {
            controller.signal.throwIfAborted();
            const context = await connect(controller.signal);
            // An abandoned connector may ignore cancellation and finish after its
            // replacement, and a reset one must not become current.
            controller.signal.throwIfAborted();
            if (pending === current) active = context;
            return context;
          }).finally(() => { if (pending === current) pending = null; }) };
          pending = current;
        }
        flight = pending;
        flight.users += 1;
        return await awaitWithSignal(flight.promise, signal);
      } finally {
        if (flight && --flight.users === 0 && pending === flight) {
          pending = null;
          // One cancelled caller must not cancel another caller's verification.
          flight.controller.abort(signal.reason);
        }
      }
    },

    forget(context): void {
      if (active === context) active = null;
    },

    reset(): void {
      active = null;
      pending = null;
    },
  };
}

export function createDecryptionServiceSession(config: DecryptionServiceConnectionConfig): DecryptionServiceSession {
  // Own one PolicyStore lazily across all reconnections so monotonic high-water marks
  // learned from CDN fetches never reset across session.forget() or TTL expiry.
  let sharedStore: PolicyStore | undefined = config.policyStore;
  // Single-flighted: concurrent first calls share one verification.
  return sessionFromConnector((signal) => {
    if (!sharedStore && config.release) {
      sharedStore = createPolicyStore({
        network: config.network,
        initialPolicy: config.release.releasePolicy,
        releaseAuthorities: config.release.releaseAuthorities,
        mainnetTrust: null,
        ...(config.policyUrl ? { policyUrl: config.policyUrl } : {}),
        ...(config.policyCacheTtlMs !== undefined ? { cacheTtlMs: config.policyCacheTtlMs } : {}),
        ...(config.policyRefreshCooldownMs !== undefined
          ? { refreshCooldownMs: config.policyRefreshCooldownMs }
          : {}),
        ...(config.transport ? { transport: config.transport } : {}),
        ...(config.nowMs ? { nowMs: config.nowMs } : {}),
      });
    }
    const effectiveConfig: DecryptionServiceConnectionConfig = sharedStore
      ? { ...config, policyStore: sharedStore }
      : config;
    return connectAndVerifyTvc(effectiveConfig, signal);
  });
}
