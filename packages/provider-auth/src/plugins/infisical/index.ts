import { readHttpError, type FetchLike, type ServiceAccountConnector } from "../../connector.js";
import type { SecretVault } from "../../keychain.js";

const DEFAULT_SITE_URL = "https://app.infisical.com";

export interface InfisicalSecretVaultOptions {
  readonly siteUrl?: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly projectId: string;
  readonly environment: string;
  readonly secretPath?: string;
  readonly fetch?: FetchLike;
}

export function createInfisicalSecretVault(options: InfisicalSecretVaultOptions): SecretVault {
  const siteUrl = (options.siteUrl ?? DEFAULT_SITE_URL).replace(/\/+$/, "");
  const secretPath = options.secretPath ?? "/";
  const fetchFn = options.fetch ?? globalThis.fetch;

  let cachedToken: string | undefined;
  let tokenExpiresAtMs = 0;

  async function getAccessToken(): Promise<string> {
    if (cachedToken && Date.now() < tokenExpiresAtMs) {
      return cachedToken;
    }
    const res = await fetchFn(`${siteUrl}/api/v1/auth/universal-auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        clientId: options.clientId,
        clientSecret: options.clientSecret,
      }),
    });
    if (!res.ok) {
      throw new Error(`Infisical Universal Auth login failed: ${await readHttpError(res)}`);
    }
    const data = (await res.json()) as { accessToken?: string; expiresIn?: number };
    if (!data.accessToken) {
      throw new Error("Infisical Universal Auth response missing accessToken");
    }
    const ttlSeconds = typeof data.expiresIn === "number" && data.expiresIn > 60 ? data.expiresIn - 60 : 3000;
    cachedToken = data.accessToken;
    tokenExpiresAtMs = Date.now() + ttlSeconds * 1000;
    return cachedToken;
  }

  function queryParams(): string {
    const params = new URLSearchParams({
      projectId: options.projectId,
      environment: options.environment,
      secretPath,
    });
    return params.toString();
  }

  return {
    async get(key: string): Promise<string | undefined> {
      const token = await getAccessToken();
      const res = await fetchFn(
        `${siteUrl}/api/v4/secrets/${encodeURIComponent(key)}?${queryParams()}`,
        {
          method: "GET",
          headers: { Authorization: `Bearer ${token}` },
        },
      );
      if (res.status === 404) {
        return undefined;
      }
      if (!res.ok) {
        throw new Error(`Infisical get secret failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { secret?: { secretValue?: string } };
      return data.secret?.secretValue;
    },

    async set(key: string, value: string): Promise<void> {
      const token = await getAccessToken();
      const body = {
        projectId: options.projectId,
        environment: options.environment,
        secretPath,
        secretValue: value,
      };
      const updateRes = await fetchFn(
        `${siteUrl}/api/v4/secrets/${encodeURIComponent(key)}`,
        {
          method: "PATCH",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        },
      );
      if (updateRes.ok) {
        return;
      }
      if (updateRes.status !== 404) {
        throw new Error(`Infisical update secret failed: ${await readHttpError(updateRes)}`);
      }
      const createRes = await fetchFn(
        `${siteUrl}/api/v4/secrets/${encodeURIComponent(key)}`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
        },
      );
      if (!createRes.ok) {
        throw new Error(`Infisical create secret failed: ${await readHttpError(createRes)}`);
      }
    },

    async delete(key: string): Promise<void> {
      const token = await getAccessToken();
      const res = await fetchFn(
        `${siteUrl}/api/v4/secrets/${encodeURIComponent(key)}`,
        {
          method: "DELETE",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            projectId: options.projectId,
            environment: options.environment,
            secretPath,
          }),
        },
      );
      if (!res.ok && res.status !== 404) {
        throw new Error(`Infisical delete secret failed: ${await readHttpError(res)}`);
      }
    },

    async listPrefix(prefix: string): Promise<readonly string[]> {
      const token = await getAccessToken();
      const res = await fetchFn(`${siteUrl}/api/v4/secrets?${queryParams()}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        throw new Error(`Infisical list secrets failed: ${await readHttpError(res)}`);
      }
      const data = (await res.json()) as { secrets?: Array<{ secretKey?: string }> };
      return (data.secrets ?? [])
        .map((s) => s.secretKey)
        .filter((k): k is string => typeof k === "string" && k.startsWith(prefix));
    },
  };
}

export interface InfisicalMachineIdentityConnectorOptions {
  readonly siteUrl?: string;
  readonly adminToken: string;
  readonly organizationId: string;
  readonly roleId?: string;
  readonly fetch?: FetchLike;
}

export function createInfisicalMachineIdentityConnector(
  options: InfisicalMachineIdentityConnectorOptions,
): ServiceAccountConnector {
  const siteUrl = (options.siteUrl ?? DEFAULT_SITE_URL).replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  const headers = (): Record<string, string> => ({
    Authorization: `Bearer ${options.adminToken}`,
    "Content-Type": "application/json",
  });

  return {
    service: "infisical",

    async connect(context) {
      const createIdentityRes = await fetchFn(`${siteUrl}/api/v1/identities`, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({
          name: `mapae-${context.identity.agentId}`,
          organizationId: options.organizationId,
          ...(options.roleId ? { roleId: options.roleId } : {}),
        }),
      });
      if (!createIdentityRes.ok) {
        throw new Error(
          `Infisical create Machine Identity failed: ${await readHttpError(createIdentityRes)}`,
        );
      }

      const identityData = (await createIdentityRes.json()) as {
        identity?: { id?: string };
        id?: string;
      };
      const identityId = identityData.identity?.id ?? identityData.id;
      if (!identityId) {
        throw new Error("Infisical create identity response missing id");
      }

      const cleanupIdentity = async (): Promise<void> => {
        try {
          await fetchFn(`${siteUrl}/api/v1/identities/${encodeURIComponent(identityId)}`, {
            method: "DELETE",
            headers: headers(),
          });
        } catch {
          // Best-effort rollback on partial creation failure
        }
      };

      const attachRes = await fetchFn(
        `${siteUrl}/api/v1/auth/universal-auth/identities/${encodeURIComponent(identityId)}`,
        {
          method: "POST",
          headers: headers(),
          body: JSON.stringify({
            clientSecretTrustedIps: [{ ipAddress: "0.0.0.0/0" }],
            accessTokenTrustedIps: [{ ipAddress: "0.0.0.0/0" }],
            accessTokenTTL: 2592000,
            accessTokenMaxTTL: 2592000,
            accessTokenNumUsesLimit: 0,
          }),
        },
      );
      if (!attachRes.ok) {
        await cleanupIdentity();
        throw new Error(
          `Infisical attach Universal Auth failed: ${await readHttpError(attachRes)}`,
        );
      }

      const secretRes = await fetchFn(
        `${siteUrl}/api/v1/auth/universal-auth/identities/${encodeURIComponent(identityId)}/client-secrets`,
        {
          method: "POST",
          headers: headers(),
          body: JSON.stringify({
            description: `Mapae ${context.mapaeId}`,
            numUsesLimit: 0,
            ttl: 0,
          }),
        },
      );
      if (!secretRes.ok) {
        await cleanupIdentity();
        throw new Error(
          `Infisical create Universal Auth secret failed: ${await readHttpError(secretRes)}`,
        );
      }

      const secretData = (await secretRes.json()) as { clientSecret?: string };
      if (!secretData.clientSecret) {
        await cleanupIdentity();
        throw new Error("Infisical client-secrets response missing clientSecret");
      }

      return {
        externalRef: `infisical:identity:${identityId}`,
        secret: secretData.clientSecret,
        metadata: {
          identityId,
          organizationId: options.organizationId,
        },
      };
    },

    async verify(binding) {
      const identityId = String(binding.metadata?.identityId ?? "");
      if (!identityId) {
        return binding.status;
      }
      const res = await fetchFn(
        `${siteUrl}/api/v1/identities/${encodeURIComponent(identityId)}`,
        {
          method: "GET",
          headers: headers(),
        },
      );
      if (res.status === 404) return "revoked";
      return res.ok ? "active" : "failed";
    },

    async revoke(binding) {
      const identityId = String(binding.metadata?.identityId ?? "");
      if (!identityId) {
        return;
      }
      const res = await fetchFn(
        `${siteUrl}/api/v1/identities/${encodeURIComponent(identityId)}`,
        {
          method: "DELETE",
          headers: headers(),
        },
      );
      if (!res.ok && res.status !== 404) {
        throw new Error(
          `Infisical delete Machine Identity failed: ${await readHttpError(res)}`,
        );
      }
    },
  };
}
