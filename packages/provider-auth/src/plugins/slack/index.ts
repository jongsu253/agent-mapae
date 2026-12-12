import { requestRevocation, requireRevocationToken, RevocationError } from "../../revocation.js";
import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createSlackBotConnector(options: {
  readonly botToken: string;
  readonly revokeSharedToken?: boolean;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://slack.com/api").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "slack",
    revocation: options.revokeSharedToken ? "shared-token" : undefined,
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
        metadata: {
          teamId: data.team_id,
          botId: data.bot_id,
          userId: data.user_id,
          sharedBotToken: true,
        },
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
      // Slack bot tokens are shared workspace credentials; avoid revoking the entire workspace bot
      // unless explicitly opted in via revokeSharedToken: true.
      if (!options.revokeSharedToken) return;
      requireRevocationToken(storedSecret);
      const res = await requestRevocation(fetchFn, `${baseUrl}/auth.revoke`, {
        method: "POST",
        headers: { Authorization: `Bearer ${storedSecret}` },
      });
      const result = (await res.json().catch(() => undefined)) as
        | { ok?: boolean; revoked?: boolean }
        | undefined;
      if (!result?.ok || result.revoked === false) {
        throw new RevocationError("Slack auth.revoke did not confirm revocation");
      }
    },
  };
}
