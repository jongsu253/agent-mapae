import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createSlackBotConnector(options: {
  readonly botToken: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://slack.com/api").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "slack",
    async connect() {
      const res = await fetchFn(`${baseUrl}/auth.test`, {
        method: "POST",
        headers: { Authorization: `Bearer ${options.botToken}` },
      });
      if (!res.ok) {
        throw new Error(`Slack auth.test failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as {
        ok?: boolean;
        bot_id?: string;
        user_id?: string;
        team_id?: string;
        error?: string;
      };
      if (!data.ok) {
        throw new Error(`Slack auth.test error: ${data.error ?? "unknown"}`);
      }
      return {
        externalRef: `slack:${data.team_id ?? "team"}:${data.bot_id ?? data.user_id ?? "bot"}`,
        secret: options.botToken,
        metadata: { teamId: data.team_id, botId: data.bot_id, userId: data.user_id },
      };
    },
    async verify(_binding, storedSecret) {
      if (!storedSecret) return "revoked";
      const res = await fetchFn(`${baseUrl}/auth.test`, {
        method: "POST",
        headers: { Authorization: `Bearer ${storedSecret}` },
      });
      if (!res.ok) return "failed";
      const data = (await res.json()) as { ok?: boolean };
      return data.ok ? "active" : "revoked";
    },
    async revoke(_binding, storedSecret) {
      if (!storedSecret) return;
      const res = await fetchFn(`${baseUrl}/auth.revoke`, {
        method: "POST",
        headers: { Authorization: `Bearer ${storedSecret}` },
      });
      if (!res.ok) {
        throw new Error(`Slack auth.revoke failed: ${await readHttpError(res)}`);
      }
    },
  };
}
