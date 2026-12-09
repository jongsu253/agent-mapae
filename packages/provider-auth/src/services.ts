import { createSign } from "node:crypto";
import type {
  CapabilityBinding,
  CapabilityBindingStatus,
  CapabilityProvider,
  ProvisionContext,
} from "@agent-mapae/core";
import type { AgentKeychain } from "./keychain.js";

export type FetchLike = typeof globalThis.fetch;

export interface ServiceConnectionResult {
  readonly externalRef: string;
  readonly secret?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface ServiceAccountConnector {
  readonly service: string;
  connect(context: ProvisionContext): Promise<ServiceConnectionResult>;
  verify(binding: CapabilityBinding, storedSecret?: string): Promise<CapabilityBindingStatus>;
  revoke(binding: CapabilityBinding, storedSecret?: string): Promise<void>;
}

async function readError(res: Response): Promise<string> {
  try {
    const text = await res.text();
    return text ? `${res.status} ${res.statusText}: ${text}` : `${res.status} ${res.statusText}`;
  } catch {
    return `${res.status} ${res.statusText}`;
  }
}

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
        throw new Error(`GitHub App token issuance failed: ${await readError(res)}`);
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
      if (!storedSecret) return;
      const res = await fetchFn(`${baseUrl}/installation/token`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${storedSecret}`,
          Accept: "application/vnd.github+json",
          "User-Agent": "agent-mapae/0.0.1",
        },
      });
      if (!res.ok && res.status !== 401 && res.status !== 404) {
        throw new Error(`GitHub App token revoke failed: ${await readError(res)}`);
      }
    },
  };
}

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
        throw new Error(`Slack auth.test failed: ${await readError(res)}`);
      }
      const data = (await res.json()) as { ok?: boolean; bot_id?: string; user_id?: string; team_id?: string; error?: string };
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
        throw new Error(`Slack auth.revoke failed: ${await readError(res)}`);
      }
    },
  };
}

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
        throw new Error(`Linear OAuth token failed: ${await readError(res)}`);
      }
      const data = (await res.json()) as { access_token?: string; token_type?: string };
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
        throw new Error(`Linear OAuth revoke failed: ${await readError(res)}`);
      }
    },
  };
}

export function createNotionIntegrationConnector(options: {
  readonly integrationToken: string;
  readonly baseUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const baseUrl = (options.baseUrl ?? "https://api.notion.com/v1").replace(/\/+$/, "");
  const fetchFn = options.fetch ?? globalThis.fetch;

  const headers = (token: string): Record<string, string> => ({
    Authorization: `Bearer ${token}`,
    "Notion-Version": "2022-06-28",
  });

  return {
    service: "notion",
    async connect() {
      const res = await fetchFn(`${baseUrl}/users/me`, {
        method: "GET",
        headers: headers(options.integrationToken),
      });
      if (!res.ok) {
        throw new Error(`Notion users/me failed: ${await readError(res)}`);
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
        headers: headers(storedSecret),
      });
      if (res.status === 401) return "revoked";
      return res.ok ? "active" : "failed";
    },
    async revoke() {
      // Notion internal integrations have no token revocation API; revocation purges the secret from AgentKeychain.
    },
  };
}

export function createGoogleServiceAccountConnector(options: {
  readonly clientEmail: string;
  readonly privateKeyPem: string;
  readonly scopes: readonly string[];
  readonly tokenUrl?: string;
  readonly revokeUrl?: string;
  readonly fetch?: FetchLike;
}): ServiceAccountConnector {
  const tokenUrl = options.tokenUrl ?? "https://oauth2.googleapis.com/token";
  const revokeUrl = options.revokeUrl ?? "https://oauth2.googleapis.com/revoke";
  const fetchFn = options.fetch ?? globalThis.fetch;

  function buildJwtAssertion(): string {
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({
        iss: options.clientEmail,
        scope: options.scopes.join(" "),
        aud: tokenUrl,
        iat: now,
        exp: now + 3600,
      }),
    ).toString("base64url");
    const signingInput = `${header}.${payload}`;
    const signature = createSign("RSA-SHA256")
      .update(signingInput)
      .sign(options.privateKeyPem)
      .toString("base64url");
    return `${signingInput}.${signature}`;
  }

  return {
    service: "google",
    async connect() {
      const form = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: buildJwtAssertion(),
      });
      const res = await fetchFn(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!res.ok) {
        throw new Error(`Google Service Account token failed: ${await readError(res)}`);
      }
      const data = (await res.json()) as { access_token?: string };
      if (!data.access_token) {
        throw new Error("Google OAuth response missing access_token");
      }
      return {
        externalRef: `google:${options.clientEmail}`,
        secret: data.access_token,
        metadata: { clientEmail: options.clientEmail, scopes: options.scopes },
      };
    },
    async verify(binding, storedSecret) {
      return storedSecret ? binding.status : "revoked";
    },
    async revoke(_binding, storedSecret) {
      if (!storedSecret) return;
      const form = new URLSearchParams({ token: storedSecret });
      const res = await fetchFn(revokeUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      });
      if (!res.ok && res.status !== 400) {
        throw new Error(`Google OAuth revoke failed: ${await readError(res)}`);
      }
    },
  };
}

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
    async connect() {
      const res = await fetchFn(`${baseUrl}/v1/auth/approle/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ role_id: options.roleId, secret_id: options.secretId }),
      });
      if (!res.ok) {
        throw new Error(`Vault AppRole login failed: ${await readError(res)}`);
      }
      const data = (await res.json()) as { auth?: { client_token?: string; lease_duration?: number } };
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
      if (!storedSecret) return;
      const res = await fetchFn(`${baseUrl}/v1/auth/token/revoke-self`, {
        method: "POST",
        headers: { "X-Vault-Token": storedSecret },
      });
      if (!res.ok && res.status !== 403) {
        throw new Error(`Vault token revoke-self failed: ${await readError(res)}`);
      }
    },
  };
}

export function createServiceAuthProvider(
  connector: ServiceAccountConnector,
  keychain?: AgentKeychain,
  options: { readonly providerId?: string } = {},
): CapabilityProvider {
  const providerId = options.providerId ?? `auth-${connector.service}`;

  return {
    kind: "auth",
    providerId,

    async provision(context: ProvisionContext): Promise<CapabilityBinding> {
      const result = await connector.connect(context);
      if (result.secret && keychain) {
        await keychain.storeProvisionedCredential(context.mapaeId, connector.service, result.secret);
      }

      return {
        kind: "auth",
        providerId,
        externalRef: result.externalRef,
        status: "active",
        updatedAt: new Date().toISOString(),
        metadata: {
          service: connector.service,
          storedInKeychain: Boolean(result.secret && keychain),
          ...result.metadata,
        },
      };
    },

    async suspend(_mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      return {
        ...binding,
        status: "suspended",
        updatedAt: new Date().toISOString(),
      };
    },

    async revoke(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBinding> {
      const secret = keychain
        ? await keychain.getCredentialForRevocation(mapaeId, connector.service)
        : undefined;
      await connector.revoke(binding, secret);
      if (keychain) {
        await keychain.revokeAllForMapae(mapaeId);
      }
      return {
        ...binding,
        status: "revoked",
        updatedAt: new Date().toISOString(),
      };
    },

    async getStatus(mapaeId: string, binding: CapabilityBinding): Promise<CapabilityBindingStatus> {
      const secret = keychain ? await keychain.getCredential(mapaeId, connector.service) : undefined;
      return connector.verify(binding, secret);
    },
  };
}
