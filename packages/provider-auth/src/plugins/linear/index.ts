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
      if (!storedSecret) return;
      const form = new URLSearchParams({ token: storedSecret });
      const res = await fetchFn(`${baseUrl}/oauth/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!res.ok && res.status !== 400 && res.status !== 401) {
        throw new Error(`Linear OAuth revoke failed: ${await readHttpError(res)}`);
      }
    },
  };
}
