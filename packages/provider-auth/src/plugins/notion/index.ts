import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

function notionHeaders(token: string): Record<string, string> {
  return {
    Authorization: `Bearer ${token}`,
    "Notion-Version": "2022-06-28",
  };
}

export function createNotionIntegrationConnector(options: {
  readonly integrationToken: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://api.notion.com/v1").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "notion",
    async connect() {
      const res = await fetchFn(`${baseUrl}/users/me`, {
        method: "GET",
        headers: notionHeaders(options.integrationToken),
      });
      if (!res.ok) {
        throw new Error(`Notion users/me failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { id?: string; name?: string };
      if (!data.id) {
        throw new Error("Notion users/me response missing bot id");
      }
      return {
        externalRef: `notion:bot:${data.id}`,
        secret: options.integrationToken,
        metadata: { botId: data.id, botName: data.name },
      };
    },
    async verify(_binding, storedSecret) {
      if (!storedSecret) return "revoked";
      const res = await fetchFn(`${baseUrl}/users/me`, {
        method: "GET",
        headers: notionHeaders(storedSecret),
      });
      if (res.status === 401) return "revoked";
      return res.ok ? "active" : "failed";
    },
    async revoke() {
      // Notion internal integrations have no token revocation API; revocation purges the secret from AgentKeychain.
    },
  };
}
