import { requestRevocation, requireRevocationToken } from "../../revocation.js";
import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createLinearAppConnector(options: {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly scope?: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://api.linear.app").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "linear",
    revocation: "token",
    async connect() {
      const form = new URLSearchParams({
        grant_type: "client_credentials",
        client_id: options.clientId,
        client_secret: options.clientSecret,
        actor: "app",
        scope: options.scope ?? "read,write,issues:create",
      });
      const res = await fetchFn(`${baseUrl}/oauth/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!res.ok) {
        throw new Error(`Linear OAuth token failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { access_token?: string };
      if (!data.access_token) {
        throw new Error("Linear OAuth response missing access_token");
      }
      return {
        externalRef: `linear:app:${options.clientId}`,
        secret: data.access_token,
        metadata: { actor: "app", clientId: options.clientId },
      };
    },
    async verify(binding, storedSecret) {
      return storedSecret ? binding.status : "revoked";
    },
    async revoke(_binding, storedSecret) {
      requireRevocationToken(storedSecret);
      const form = new URLSearchParams({ token: storedSecret });
      await requestRevocation(
        fetchFn,
        `${baseUrl}/oauth/revoke`,
        {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
        },
        [400, 401],
      );
    },
  };
}
