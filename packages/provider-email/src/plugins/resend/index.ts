import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import {
  readErrorDetail,
  resolveAgentDomain,
  slugifyAgentName,
  type FetchLike,
} from "../../utils.js";

export interface ResendEmailProviderOptions {
  readonly apiKey: string;
  readonly domain?: string;
  readonly baseUrl?: string;
  readonly forwarding?: boolean;
  readonly providerId?: string;
  readonly fetch?: FetchLike;
}

const DEFAULT_BASE_URL = "https://api.resend.com";
const USER_AGENT = "agent-mapae/0.0.1";

export function createResendEmailProvider(options: ResendEmailProviderOptions): CapabilityProvider {
  const providerId = options.providerId ?? "resend";
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  const headers = (): Record<string, string> => ({
    Authorization: `Bearer ${options.apiKey}`,
    "Content-Type": "application/json",
    "User-Agent": USER_AGENT,
  });

  return {
    kind: "email",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const domain = resolveAgentDomain(options.domain, context.identity.sponsor.domain);
      const username =
        typeof context.config?.username === "string" && context.config.username.length > 0
          ? context.config.username
          : slugifyAgentName(context.identity.name);
      const emailAddress = `${username}@${domain}`;

      const body: Record<string, unknown> = {
        email_address: emailAddress,
        name: context.identity.name,
        from_name: context.identity.name,
      };
      if (options.forwarding !== undefined) {
        body.forwarding = options.forwarding;
      }

      const res = await fetchFn(`${baseUrl}/inboxes`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        throw new Error(`Resend provision failed: ${await readErrorDetail(res)}`);
      }

      const data = (await res.json()) as { id?: string };
      if (!data.id) {
        throw new Error("Resend provision response missing inbox id");
      }

      return {
        kind: "email",
        providerId,
        externalRef: emailAddress,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          inboxId: data.id,
          address: emailAddress,
          domain,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      // Resend Inboxes API has no native deactivate endpoint; suspension is enforced at the control plane gate.
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
        metadata: {
          ...binding.metadata,
          suspendStrategy: "control-plane-gate",
        },
      };
    },

    async revoke(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const inboxId = String(binding.metadata?.inboxId ?? binding.externalRef ?? "");
      if (!inboxId) {
        throw new Error("Resend revoke requires inboxId or externalRef");
      }

      const res = await fetchFn(`${baseUrl}/inboxes/${encodeURIComponent(inboxId)}`, {
        method: "DELETE",
        headers: headers(),
      });

      if (!res.ok && res.status !== 404) {
        throw new Error(`Resend revoke failed: ${await readErrorDetail(res)}`);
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

      if (res.status === 404) {
        return "revoked";
      }
      if (!res.ok) {
        throw new Error(`Resend status check failed: ${await readErrorDetail(res)}`);
      }

      return binding.status === "suspended" ? "suspended" : "active";
    },
  };
}
