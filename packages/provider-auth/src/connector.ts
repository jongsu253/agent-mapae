import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import type { AgentKeychain } from "./keychain.js";
import { RevocationError } from "./revocation.js";

export type FetchLike = typeof globalThis.fetch;

export interface ServiceConnectionResult {
  readonly externalRef: string;
  readonly secret?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface ServiceAccountConnector {
  readonly service: string;
  /** Only per-agent tokens allow immediate retries. References can be retried after purge. */
  readonly revocation?: "token" | "shared-token" | "reference";
  connect(context: ProvisionContext): Promise<ServiceConnectionResult>;
  verify(binding: CapabilityBinding, storedSecret?: string): Promise<CapabilityBindingStatus>;
  revoke(binding: CapabilityBinding, storedSecret?: string): Promise<void>;
}

export async function readHttpError(res: Response): Promise<string> {
  try {
    const text = await res.text();
    return text ? `${res.status} ${res.statusText}: ${text}` : `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}

// The control plane preserves the exact error on the failed binding across restarts.
const cleanupPending = "Remote revocation confirmed. Keychain purge pending.";

export function createServiceAuthProvider(
  connector: ServiceAccountConnector,
  keychain?: AgentKeychain,
  options: { readonly providerId?: string; readonly maxRevocationAttempts?: number } = {},
): CapabilityProvider {
  const providerId = options.providerId ?? `auth-${connector.service}`;
  const attempts = options.maxRevocationAttempts ?? 2;
  if (!Number.isInteger(attempts) || attempts < 1 || attempts > 3) {
    throw new RangeError("maxRevocationAttempts must be an integer from 1 to 3");
  }

  async function revokeRemote(mapaeId: string, binding: CapabilityBinding, secret?: string) {
    if (connector.revocation !== "reference") {
      secret ??= await keychain?.getCredentialForRevocation(mapaeId, connector.service, binding);
    }
    for (let attempt = 1; ; attempt++) {
      try {
        return await connector.revoke(binding, secret);
      } catch (error) {
        if (
          connector.revocation !== "token" ||
          !secret ||
          attempt >= attempts ||
          !(error instanceof RevocationError && error.transient)
        ) {
          throw error;
        }
      }
    }
  }

  async function revokeConnection(
    mapaeId: string,
    binding: CapabilityBinding,
    scope: "binding" | "mapae",
    rollback?: { secret: string; error: unknown },
  ): Promise<void> {
    const failures: unknown[] = [];
    if (rollback) {
      failures.push(connector.revocation ? new Error("Credential storage failed") : rollback.error);
    }
    if (
      scope === "mapae" &&
      connector.revocation &&
      binding.metadata?.service === connector.service &&
      binding.status === "failed" &&
      binding.error === cleanupPending
    ) {
      if (!keychain) throw new Error(cleanupPending);
    } else {
      try {
        await revokeRemote(mapaeId, binding, rollback?.secret);
      } catch (error) {
        failures.push(
          connector.revocation && !(error instanceof RevocationError)
            ? new Error("Remote revocation could not be confirmed. Manual verification required.")
            : error,
        );
      }
    }
    try {
      if (scope === "binding") {
        await keychain?.revokeBindingCredential(mapaeId, connector.service, binding);
      } else {
        await keychain?.revokeAllForMapae(mapaeId);
      }
    } catch (error) {
      const message =
        scope === "mapae" && !failures.length ? cleanupPending : "Keychain purge failed";
      failures.push(connector.revocation ? new Error(message) : error);
    }
    if (failures.length === 1) throw failures[0];
    if (failures.length > 1) {
      const messages = failures.map((error) =>
        error instanceof Error ? error.message : String(error),
      );
      throw new AggregateError(failures, messages.join("; "));
    }
  }

  return {
    kind: "auth",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const result = await connector.connect(context);
      const binding: CapabilityBinding = {
        kind: "auth",
        providerId,
        externalRef: result.externalRef,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          ...result.metadata,
          service: connector.service,
          storedInKeychain: Boolean(result.secret && keychain),
        },
      };
      if (result.secret && keychain) {
        try {
          await keychain.storeProvisionedCredential(
            context.mapaeId,
            connector.service,
            result.secret,
            binding,
          );
        } catch (error) {
          if (keychain.hasLiveBinding(context.mapaeId, binding)) throw error;
          await revokeConnection(context.mapaeId, binding, "binding", {
            secret: result.secret,
            error,
          });
        }
      }
      return binding;
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(mapaeId, binding, scope = "mapae"): Promise<CapabilityBinding> {
      await revokeConnection(mapaeId, binding, scope);
      return {
        ...binding,
        status: "revoked",
        error: undefined,
        updatedAt: new Date().toISOString(),
      };
    },

    async getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus> {
      const secret = keychain
        ? await keychain.getCredential(mapaeId, connector.service, binding)
        : undefined;
      return connector.verify(binding, secret);
    },
  };
}
