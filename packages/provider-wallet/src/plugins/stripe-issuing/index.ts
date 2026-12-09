import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";

export type FetchLike = typeof globalThis.fetch;

export type SpendingInterval =
  | "per_authorization"
  | "daily"
  | "weekly"
  | "monthly"
  | "yearly"
  | "all_time";

export interface StripeIssuingWalletProviderOptions {
  readonly secretKey: string;
  readonly cardholderId: string;
  readonly currency?: string;
  readonly defaultLimitCents?: number;
  readonly defaultInterval?: SpendingInterval;
  readonly allowedCategories?: readonly string[];
  readonly blockedCategories?: readonly string[];
  readonly baseUrl?: string;
  readonly providerId?: string;
  readonly fetch?: FetchLike;
}

const DEFAULT_BASE_URL = "https://api.stripe.com/v1";

async function readError(res: Response): Promise<string> {
  try {
    const text = await res.text();
    return text ? `${res.status} ${res.statusText}: ${text}` : `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}

export function createStripeIssuingWalletProvider(
  options: StripeIssuingWalletProviderOptions,
): CapabilityProvider {
  const providerId = options.providerId ?? "stripe-issuing";
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const currency = options.currency ?? "usd";
  const defaultLimitCents = options.defaultLimitCents ?? 10000;
  const defaultInterval = options.defaultInterval ?? "monthly";
  const fetchFn = options.fetch ?? globalThis.fetch;

  const headers = (): Record<string, string> => ({
    Authorization: `Bearer ${options.secretKey}`,
    "Content-Type": "application/x-www-form-urlencoded",
  });

  return {
    kind: "wallet",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const limitCents =
        typeof context.config?.budgetUsd === "number"
          ? Math.round(context.config.budgetUsd * 100)
          : defaultLimitCents;
      if (!Number.isFinite(limitCents) || limitCents <= 0) {
        throw new Error("Stripe Issuing spending limit must be a positive integer");
      }
      const interval =
        typeof context.config?.interval === "string"
          ? (context.config.interval as SpendingInterval)
          : defaultInterval;

      const form = new URLSearchParams({
        type: "virtual",
        cardholder: options.cardholderId,
        currency,
        status: "active",
        "spending_controls[spending_limits][0][amount]": String(limitCents),
        "spending_controls[spending_limits][0][interval]": interval,
        "metadata[mapae_id]": context.mapaeId,
        "metadata[agent_id]": context.identity.agentId,
      });

      options.allowedCategories?.forEach((cat, idx) => {
        form.set(`spending_controls[allowed_categories][${idx}]`, cat);
      });
      options.blockedCategories?.forEach((cat, idx) => {
        form.set(`spending_controls[blocked_categories][${idx}]`, cat);
      });

      const res = await fetchFn(`${baseUrl}/issuing/cards`, {
        method: "POST",
        headers: headers(),
        body: form.toString(),
      });

      if (!res.ok) {
        throw new Error(`Stripe Issuing provision failed: ${await readError(res)}`);
      }

      const data = (await res.json()) as {
        id?: string;
        last4?: string;
        status?: string;
        currency?: string;
      };
      if (!data.id) {
        throw new Error("Stripe Issuing provision response missing card id");
      }

      return {
        kind: "wallet",
        providerId,
        externalRef: data.id,
        status: data.status === "inactive" ? "suspended" : "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          cardId: data.id,
          last4: data.last4,
          currency: data.currency ?? currency,
          limitCents,
          interval,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const cardId = String(binding.metadata?.cardId ?? binding.externalRef ?? "");
      if (!cardId) {
        throw new Error("Stripe Issuing suspend requires cardId");
      }

      const form = new URLSearchParams({ status: "inactive" });
      const res = await fetchFn(`${baseUrl}/issuing/cards/${encodeURIComponent(cardId)}`, {
        method: "POST",
        headers: headers(),
        body: form.toString(),
      });

      if (!res.ok) {
        throw new Error(`Stripe Issuing suspend failed: ${await readError(res)}`);
      }

      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const cardId = String(binding.metadata?.cardId ?? binding.externalRef ?? "");
      if (!cardId) {
        throw new Error("Stripe Issuing revoke requires cardId");
      }

      const form = new URLSearchParams({ status: "canceled" });
      const res = await fetchFn(`${baseUrl}/issuing/cards/${encodeURIComponent(cardId)}`, {
        method: "POST",
        headers: headers(),
        body: form.toString(),
      });

      if (!res.ok && res.status !== 404) {
        throw new Error(`Stripe Issuing revoke failed: ${await readError(res)}`);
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
      const cardId = String(binding.metadata?.cardId ?? binding.externalRef ?? "");
      if (!cardId) {
        return binding.status;
      }

      const res = await fetchFn(`${baseUrl}/issuing/cards/${encodeURIComponent(cardId)}`, {
        method: "GET",
        headers: headers(),
      });

      if (res.status === 404) {
        return "revoked";
      }
      if (!res.ok) {
        throw new Error(`Stripe Issuing status check failed: ${await readError(res)}`);
      }

      const data = (await res.json()) as { status?: string };
      if (data.status === "inactive") return "suspended";
      if (data.status === "canceled") return "revoked";
      return "active";
    },
  };
}
