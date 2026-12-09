import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import { readErrorDetail, slugifyAgentName, type FetchLike } from "../../utils.js";

export interface AgentMailProviderOptions {
  readonly apiKey: string;
  readonly domain?: string;
  readonly baseUrl?: string;
  readonly providerId?: string;
  readonly fetch?: FetchLike;
}

const DEFAULT_BASE_URL = "https://api.agentmail.to/v0";

export function createAgentMailProvider(options: AgentMailProviderOptions): CapabilityProvider {
  const providerId = options.providerId ?? "agentmail";
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  const headers = (): Record<string, string> => ({
    Authorization: `Bearer ${options.apiKey}`,
    "Content-Type": "application/json",
  });

  return {
    kind: "email",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const domain =
        options.domain ??
        (context.identity.sponsor.domain ? `agents.${context.identity.sponsor.domain}` : undefined);
      const username =
        typeof context.config?.username === "string" && context.config.username.length > 0
          ? context.config.username
          : slugifyAgentName(context.identity.name);

      const body: Record<string, unknown> = {
        username,
        display_name: context.identity.name,
        client_id: context.mapaeId,
        metadata: {
          agentId: context.identity.agentId,
          mapaeId: context.mapaeId,
        },
      };
      if (domain) {
        body.domain = domain;
      }

      const res = await fetchFn(`${baseUrl}/inboxes`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        throw new Error(`AgentMail provision failed: ${await readErrorDetail(res)}`);
      }

      const data = (await res.json()) as {
        inbox_id?: string;
        email?: string;
        status?: string;
      };
      if (!data.inbox_id) {
        throw new Error("AgentMail provision response missing inbox_id");
      }

      const address = data.email ?? data.inbox_id;
      return {
        kind: "email",
        providerId,
        externalRef: address,
        status: data.status === "deactivated" ? "suspended" : "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          inboxId: data.inbox_id,
          address,
          ...(domain ? { domain } : {}),
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const inboxId = String(binding.metadata?.inboxId ?? binding.externalRef ?? "");
      if (!inboxId) {
        throw new Error("AgentMail suspend requires inboxId or externalRef");
      }

      const res = await fetchFn(`${baseUrl}/inboxes/${encodeURIComponent(inboxId)}`, {
        method: "PATCH",
        headers: headers(),
        body: JSON.stringify({ status: "deactivated" }),
      });

      if (!res.ok) {
        throw new Error(`AgentMail suspend failed: ${await readErrorDetail(res)}`);
      }

      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const inboxId = String(binding.metadata?.inboxId ?? binding.externalRef ?? "");
      if (!inboxId) {
        throw new Error("AgentMail revoke requires inboxId or externalRef");
      }

      const res = await fetchFn(`${baseUrl}/inboxes/${encodeURIComponent(inboxId)}`, {
        method: "DELETE",
        headers: headers(),
      });

      if (!res.ok && res.status !== 404) {
        throw new Error(`AgentMail revoke failed: ${await readErrorDetail(res)}`);
      }

      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
      };
    },

    async getStatus(
      _mapaeId: string,
      binding: CapabilityBinding,
    ): Promise<CapabilityBindingStatus> {
      const inboxId = String(binding.metadata?.inboxId ?? binding.externalRef ?? "");
      if (!inboxId) {
        return binding.status;
      }

      const res = await fetchFn(`${baseUrl}/inboxes/${encodeURIComponent(inboxId)}`, {
        method: "GET",
        headers: headers(),
      });

      if (res.status === 404 || res.status === 409) {
        return "revoked";
      }
      if (!res.ok) {
        throw new Error(`AgentMail status check failed: ${await readErrorDetail(res)}`);
      }

      const data = (await res.json()) as { status?: string };
      return data.status === "deactivated" ? "suspended" : "active";
    },
  };
}
