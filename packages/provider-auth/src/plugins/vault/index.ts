import { requestRevocation, requireRevocationToken } from "../../revocation.js";
import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";

export function createHashiCorpVaultConnector(options: {
  readonly address: string;
  readonly roleId: string;
  readonly secretId: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = options.address.replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  return {
    service: "vault",
    revocation: "token",
    async connect() {
      const res = await fetchFn(`${baseUrl}/v1/auth/approle/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role_id: options.roleId, secret_id: options.secretId }),
      });
      if (!res.ok) {
        throw new Error(`Vault AppRole login failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as {
        auth?: { client_token?: string; lease_duration?: number };
      };
      const token = data.auth?.client_token;
      if (!token) {
        throw new Error("Vault AppRole login response missing client_token");
      }
      return {
        externalRef: `vault:approle:${options.roleId}`,
        secret: token,
        metadata: { roleId: options.roleId, leaseDuration: data.auth?.lease_duration },
      };
    },
    async verify(_binding, storedSecret) {
      if (!storedSecret) return "revoked";
      const res = await fetchFn(`${baseUrl}/v1/auth/token/lookup-self`, {
        method: "GET",
        headers: { "X-Vault-Token": storedSecret },
      });
      if (res.status === 403 || res.status === 404) return "revoked";
      return res.ok ? "active" : "failed";
    },
    async revoke(_binding, storedSecret) {
      requireRevocationToken(storedSecret);
      await requestRevocation(
        fetchFn,
        `${baseUrl}/v1/auth/token/revoke-self`,
        {
          method: "POST",
          headers: { "X-Vault-Token": storedSecret },
        },
        [403],
      );
    },
  };
}
