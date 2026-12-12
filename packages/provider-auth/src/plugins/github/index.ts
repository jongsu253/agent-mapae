import { requestRevocation, requireRevocationToken } from "../../revocation.js";
import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createGitHubAppConnector(options: {
  readonly appJwt: string;
  readonly installationId: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "github",
    revocation: "token",
    async connect() {
      const res = await fetchFn(
        `${baseUrl}/app/installations/${encodeURIComponent(options.installationId)}/access_tokens`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${options.appJwt}`,
            Accept: "application/vnd.github+json",
            "User-Agent": "agent-mapae/0.0.1",
          },
        },
      );
      if (!res.ok) {
        throw new Error(`GitHub App token issuance failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { token?: string; expires_at?: string };
      if (!data.token) {
        throw new Error("GitHub App response missing token");
      }
      return {
        externalRef: `github:installation:${options.installationId}`,
        secret: data.token,
        metadata: { installationId: options.installationId, expiresAt: data.expires_at },
      };
    },
    async verify(binding, storedSecret) {
      if (!storedSecret) return binding.status;
      const res = await fetchFn(`${baseUrl}/installation/repositories`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${storedSecret}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "agent-mapae/0.0.1",
        },
      });
      if (res.status === 401) return "revoked";
      return res.ok ? "active" : "failed";
    },
    async revoke(_binding, storedSecret) {
      requireRevocationToken(storedSecret);
      await requestRevocation(
        fetchFn,
        `${baseUrl}/installation/token`,
        {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${storedSecret}`,
            Accept: "application/vnd.github+json",
            "User-Agent": "agent-mapae/0.0.1",
          },
        },
        [401, 404],
      );
    },
  };
}
