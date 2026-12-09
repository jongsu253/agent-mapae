import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import { resolveAgentDomain, slugifyAgentName } from "../../utils.js";

export interface AliasRouteRecord {
  readonly address: string;
  readonly mapaeId: string;
  readonly agentId: string;
  readonly status: CapabilityBindingStatus;
  readonly updatedAt: string;
}

export interface AliasStore {
  get(address: string): AliasRouteRecord | undefined | Promise<AliasRouteRecord | undefined>;
  set(record: AliasRouteRecord): void | Promise<void>;
  delete(address: string): void | Promise<void>;
}

export class InMemoryAliasStore implements AliasStore {
  private readonly routes = new Map<string, AliasRouteRecord>();

  get(address: string): AliasRouteRecord | undefined {
    return this.routes.get(address);
  }

  set(record: AliasRouteRecord): void {
    this.routes.set(record.address, record);
  }

  delete(address: string): void {
    this.routes.delete(address);
  }
}

export interface SmtpEndpointConfig {
  readonly host: string;
  readonly port: number;
  readonly secure?: boolean;
  readonly user?: string;
}

export interface ImapEndpointConfig {
  readonly host: string;
  readonly port: number;
  readonly secure?: boolean;
  readonly user?: string;
}

export interface SmtpImapEmailProviderOptions {
  readonly domain?: string;
  readonly smtp: SmtpEndpointConfig;
  readonly imap: ImapEndpointConfig;
  readonly addressingMode?: "catch-all" | "plus-alias";
  readonly baseLocalPart?: string;
  readonly store?: AliasStore;
  readonly verifyConnectivity?: () => Promise<void>;
  readonly providerId?: string;
}

export function createSmtpImapEmailProvider(
  options: SmtpImapEmailProviderOptions,
): CapabilityProvider {
  const providerId = options.providerId ?? "smtp-imap";
  const addressingMode = options.addressingMode ?? "catch-all";
  const baseLocalPart = options.baseLocalPart ?? "agents";
  const store = options.store ?? new InMemoryAliasStore();

  return {
    kind: "email",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      if (options.verifyConnectivity) {
        await options.verifyConnectivity();
      }

      const domain = resolveAgentDomain(options.domain, context.identity.sponsor.domain);
      const slug =
        typeof context.config?.username === "string" && context.config.username.length > 0
          ? context.config.username
          : slugifyAgentName(context.identity.name);

      const address =
        addressingMode === "plus-alias"
          ? `${baseLocalPart}+${slug}@${domain}`
          : `${slug}@${domain}`;

      const existing = await store.get(address);
      if (
        existing &&
        existing.mapaeId !== context.mapaeId &&
        (existing.status === "active" || existing.status === "suspended")
      ) {
        throw new Error(`Email alias already assigned: ${address}`);
      }

      const nowIso = new Date().toISOString();
      await store.set({
        address,
        mapaeId: context.mapaeId,
        agentId: context.identity.agentId,
        status: "active",
        updatedAt: nowIso,
      });

      return {
        kind: "email",
        providerId,
        externalRef: address,
        status: "active",
        updatedAt: nowIso,
        metadata: {
          address,
          addressingMode,
          smtpHost: options.smtp.host,
          smtpPort: options.smtp.port,
          imapHost: options.imap.host,
          imapPort: options.imap.port,
        },
      };
    },

    async suspend(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const address = binding.externalRef;
      if (!address) {
        throw new Error("SMTP+IMAP suspend requires externalRef address");
      }

      const nowIso = new Date().toISOString();
      const existing = await store.get(address);
      await store.set({
        address,
        mapaeId,
        agentId: existing?.agentId ?? "unknown",
        status: "suspended",
        updatedAt: nowIso,
      });

      return {
        ...binding,
        status: "suspended",
        updatedAt: nowIso,
      };
    },

    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const address = binding.externalRef;
      if (!address) {
        throw new Error("SMTP+IMAP revoke requires externalRef address");
      }

      const nowIso = new Date().toISOString();
      const existing = await store.get(address);
      await store.set({
        address,
        mapaeId,
        agentId: existing?.agentId ?? "unknown",
        status: "revoked",
        updatedAt: nowIso,
      });

      return {
        ...binding,
        status: "revoked",
        updatedAt: nowIso,
      };
    },

    async getStatus(
      _mapaeId: string,
      binding: CapabilityBinding,
    ): Promise<CapabilityBindingStatus> {
      const address = binding.externalRef;
      if (!address) {
        return binding.status;
      }

      const route = await store.get(address);
      return route ? route.status : "revoked";
    },
  };
}
