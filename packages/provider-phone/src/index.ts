import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";

export type FetchLike = typeof globalThis.fetch;

export interface KoreaAiTelPhoneProviderOptions {
  readonly apiKey: string;
  readonly accountId: string;
  readonly baseUrl?: string;
  readonly webhookUrl?: string;
  readonly providerId?: string;
  readonly fetch?: FetchLike;
}

const DEFAULT_BASE_URL = "https://api.koreaaitel.com/v1";

async function readError(res: Response): Promise<string> {
  try {
    const text = await res.text();
    return text ? `${res.status} ${res.statusText}: ${text}` : `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}

export function createKoreaAiTelPhoneProvider(
  options: KoreaAiTelPhoneProviderOptions,
): CapabilityProvider {
  const providerId = options.providerId ?? "koreaaitel";
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;
  const accountPrefix = `${baseUrl}/accounts/${encodeURIComponent(options.accountId)}`;

  const headers = (): Record<string, string> => ({
    Authorization: `Bearer ${options.apiKey}`,
    "Content-Type": "application/json",
  });

  async function pickAvailableNumber(): Promise<string> {
    const res = await fetchFn(`${accountPrefix}/numbers/available`, {
      method: "GET",
      headers: headers(),
    });
    if (!res.ok) {
      throw new Error(`Korea AI Tel available-numbers lookup failed: ${await readError(res)}`);
    }
    const data = (await res.json()) as {
      numbers?: Array<string | { number?: string }>;
      data?: Array<string | { number?: string }>;
    };
    const list = data.numbers ?? data.data ?? [];
    const first = list[0];
    const number = typeof first === "string" ? first : first?.number;
    if (!number) {
      throw new Error("Korea AI Tel returned no available numbers");
    }
    return number;
  }

  return {
    kind: "phone",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const requestedNumber =
        typeof context.config?.number === "string" && context.config.number.length > 0
          ? context.config.number
          : await pickAvailableNumber();

      const body: Record<string, unknown> = {
        number: requestedNumber,
        metadata: {
          mapaeId: context.mapaeId,
          agentId: context.identity.agentId,
        },
      };
      if (options.webhookUrl) {
        body.webhook_url = options.webhookUrl;
      }

      const res = await fetchFn(`${accountPrefix}/numbers`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify(body),
      });

      if (!res.ok) {
        throw new Error(`Korea AI Tel provision failed: ${await readError(res)}`);
      }

      const data = (await res.json()) as { number?: string };
      const number = data.number ?? requestedNumber;

      return {
        kind: "phone",
        providerId,
        externalRef: number,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          number,
          accountId: options.accountId,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const number = binding.externalRef;
      if (!number) {
        throw new Error("Korea AI Tel suspend requires externalRef number");
      }

      const res = await fetchFn(`${accountPrefix}/numbers/${encodeURIComponent(number)}`, {
        method: "PUT",
        headers: headers(),
        body: JSON.stringify({ webhook_url: null, active: false }),
      });

      if (!res.ok) {
        throw new Error(`Korea AI Tel suspend failed: ${await readError(res)}`);
      }

      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const number = binding.externalRef;
      if (!number) {
        throw new Error("Korea AI Tel revoke requires externalRef number");
      }

      const res = await fetchFn(`${accountPrefix}/numbers/${encodeURIComponent(number)}`, {
        method: "DELETE",
        headers: headers(),
      });

      if (!res.ok && res.status !== 404) {
        throw new Error(`Korea AI Tel revoke failed: ${await readError(res)}`);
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
      const number = binding.externalRef;
      if (!number) {
        return binding.status;
      }

      const res = await fetchFn(`${accountPrefix}/numbers/${encodeURIComponent(number)}`, {
        method: "GET",
        headers: headers(),
      });

      if (res.status === 404) {
        return "revoked";
      }
      if (!res.ok) {
        throw new Error(`Korea AI Tel status check failed: ${await readError(res)}`);
      }

      return binding.status === "suspended" ? "suspended" : "active";
    },
  };
}
