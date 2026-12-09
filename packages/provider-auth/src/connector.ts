import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import type { AgentKeychain } from "./keychain.js";

export type FetchLike = typeof globalThis.fetch;

export interface ServiceConnectionResult {
  readonly externalRef: string;
  readonly secret?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface ServiceAccountConnector {
  readonly service: string;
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

export function createServiceAuthProvider(
  connector: ServiceAccountConnector,
  keychain?: AgentKeychain,
  options: { readonly providerId?: string } = {},
): CapabilityProvider {
  const providerId = options.providerId ?? `auth-${connector.service}`;

  return {
    kind: "auth",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const result = await connector.connect(context);
      if (result.secret && keychain) {
        await keychain.storeProvisionedCredential(
          context.mapaeId,
          connector.service,
          result.secret,
        );
      }

      return {
        kind: "auth",
        providerId,
        externalRef: result.externalRef,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          service: connector.service,
          storedInKeychain: Boolean(result.secret && keychain),
          ...result.metadata,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const secret = keychain
        ? await keychain.getCredentialForRevocation(mapaeId, connector.service)
        : undefined;
      await connector.revoke(binding, secret);
      if (keychain) {
        await keychain.revokeAllForMapae(mapaeId);
      }
      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
      };
    },

    async getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus> {
      const secret = keychain
        ? await keychain.getCredential(mapaeId, connector.service)
        : undefined;
      return connector.verify(binding, secret);
    },
  };
}
