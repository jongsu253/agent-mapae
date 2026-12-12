import {
  MapaeControlPlane,
  ProviderRegistry,
  openEncryptedStore,
  type CapabilityKind,
} from "@agent-mapae/core";
import {
  AgentKeychain,
  createGitHubAppConnector,
  createHashiCorpVaultConnector,
  createInfisicalMachineIdentityConnector,
  createLinearAppConnector,
  createNotionIntegrationConnector,
  createServiceAuthProvider,
  createSlackBotConnector,
} from "@agent-mapae/provider-auth";
import {
  createAgentMailProvider,
  createResendEmailProvider,
  createSmtpImapEmailProvider,
} from "@agent-mapae/provider-email";
import { createKoreaAiTelPhoneProvider } from "@agent-mapae/provider-phone";
import { createDnsTxtVerificationProvider } from "@agent-mapae/provider-verification";
import { createStripeIssuingWalletProvider } from "@agent-mapae/provider-wallet";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import { createMapaeHttpServer, parseOrganizationApiKeys } from "./server.js";

export type EnvRecord = Readonly<Record<string, string | undefined>>;

/** Bootstrap the server and keep the keychain and issuer on the same store. */
export function createServerFromEnv(env: EnvRecord) {
  const host = env.HOST ?? "127.0.0.1";
  const issuer = env.MAPAE_ISSUER ?? "https://mapae.example.org";
  const apiKey = env.MAPAE_API_KEY || undefined;
  const organizationApiKeys = parseOrganizationApiKeys(env.MAPAE_ORG_API_KEYS);
  const authenticated = Boolean(apiKey || organizationApiKeys);
  const path = env.MAPAE_STORE_PATH;
  const key = env.MAPAE_STORE_KEY;
  const maxWalletBudgetUsd = env.MAPAE_MAX_WALLET_BUDGET_USD
    ? Number(env.MAPAE_MAX_WALLET_BUDGET_USD)
    : 1000;
  if (path !== undefined || key !== undefined) {
    if (!path?.trim() || !key) {
      throw new Error("Configure both MAPAE_STORE_PATH and MAPAE_STORE_KEY");
    }
    if (!authenticated) {
      throw new Error("Persistent storage requires MAPAE_API_KEY or MAPAE_ORG_API_KEYS");
    }
    if (key === apiKey || Object.values(organizationApiKeys ?? {}).includes(key)) {
      throw new Error("MAPAE_STORE_KEY must be distinct from management keys");
    }
  }
  const store = path && key ? openEncryptedStore(path, key) : undefined;
  try {
    const providers = new ProviderRegistry();
    const controlPlane = new MapaeControlPlane({
      issuer,
      providers,
      store,
      providerTimeoutMs:
        env.MAPAE_PROVIDER_TIMEOUT_MS === undefined
          ? undefined
          : Number(env.MAPAE_PROVIDER_TIMEOUT_MS),
      signingAlgorithm: env.MAPAE_SIGNING_ALGORITHM === "ML-DSA-65" ? "ML-DSA-65" : "EdDSA",
    });
    const keychain = new AgentKeychain(controlPlane, store?.vault);
    const { activeProviders, hasRealProvider } = loadProvidersFromEnv(env, {
      registry: providers,
      keychain,
    });
    const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
    if (
      (hasRealProvider || !isLoopback) &&
      !authenticated &&
      env.MAPAE_ALLOW_UNAUTHENTICATED !== "true"
    ) {
      throw new Error(
        "Real providers or non-loopback hosts require MAPAE_API_KEY or MAPAE_ORG_API_KEYS. Use --allow-unauthenticated only for local testing.",
      );
    }
    const { signingAlgorithm } = controlPlane;
    const { server } = createMapaeHttpServer({
      issuer,
      signingAlgorithm,
      providers,
      controlPlane,
      apiKey,
      organizationApiKeys,
      maxWalletBudgetUsd,
      agentCards: env.MAPAE_A2A_CARDS === "true" ? {} : undefined,
    });
    if (store) server.once("close", () => store.close());
    return { server, host, signingAlgorithm, authenticated, activeProviders };
  } catch (error) {
    store?.close();
    throw error;
  }
}

export interface LoadProvidersOptions {
  readonly registry?: ProviderRegistry;
  readonly keychain?: AgentKeychain;
}

function requireEnv(env: EnvRecord, key: string, context: string): string {
  const val = env[key];
  if (!val) {
    throw new Error(`Missing required environment variable ${key} for ${context}`);
  }
  return val;
}

/**
 * Builds or populates a ProviderRegistry from environment variables, falling back to mock
 * providers for unconfigured capabilities while retaining coexisting providers.
 */
export function loadProvidersFromEnv(
  env: EnvRecord = process.env,
  options: LoadProvidersOptions = {},
): {
  readonly registry: ProviderRegistry;
  readonly activeProviders: Record<CapabilityKind, string>;
  readonly hasRealProvider: boolean;
} {
  const registry = options.registry ?? createMockProviderRegistry();
  if (options.registry) {
    for (const mockProvider of createMockProviderRegistry().list()) {
      if (!registry.has(mockProvider.kind, mockProvider.providerId)) {
        registry.register(mockProvider);
      }
    }
  }

  // --- Email ---
  if (env.RESEND_API_KEY) {
    registry.register(
      createResendEmailProvider({
        apiKey: env.RESEND_API_KEY,
        domain: env.RESEND_DOMAIN,
        baseUrl: env.RESEND_BASE_URL,
      }),
      { setDefault: !env.MAPAE_EMAIL_PROVIDER || env.MAPAE_EMAIL_PROVIDER === "resend" },
    );
  }
  if (env.AGENTMAIL_API_KEY) {
    registry.register(
      createAgentMailProvider({
        apiKey: env.AGENTMAIL_API_KEY,
        domain: env.AGENTMAIL_DOMAIN,
        baseUrl: env.AGENTMAIL_BASE_URL,
      }),
      { setDefault: !env.MAPAE_EMAIL_PROVIDER || env.MAPAE_EMAIL_PROVIDER === "agentmail" },
    );
  }
  if (env.SMTP_HOST && env.IMAP_HOST) {
    registry.register(
      createSmtpImapEmailProvider({
        domain: env.SMTP_DOMAIN,
        addressingMode: env.SMTP_ADDRESSING_MODE === "plus-alias" ? "plus-alias" : "catch-all",
        baseLocalPart: env.SMTP_BASE_LOCAL_PART,
        smtp: {
          host: env.SMTP_HOST,
          port: Number(env.SMTP_PORT ?? "587"),
          user: env.SMTP_USER,
        },
        imap: {
          host: env.IMAP_HOST,
          port: Number(env.IMAP_PORT ?? "993"),
          user: env.IMAP_USER,
        },
      }),
      { setDefault: !env.MAPAE_EMAIL_PROVIDER || env.MAPAE_EMAIL_PROVIDER === "smtp-imap" },
    );
  }

  const emailChoice = env.MAPAE_EMAIL_PROVIDER;
  if (emailChoice && emailChoice !== "mock") {
    const selected = registry.get("email", emailChoice);
    if (!selected) {
      if (emailChoice === "resend")
        requireEnv(env, "RESEND_API_KEY", "MAPAE_EMAIL_PROVIDER=resend");
      if (emailChoice === "agentmail")
        requireEnv(env, "AGENTMAIL_API_KEY", "MAPAE_EMAIL_PROVIDER=agentmail");
      if (emailChoice === "smtp-imap") {
        requireEnv(env, "SMTP_HOST", "MAPAE_EMAIL_PROVIDER=smtp-imap");
        requireEnv(env, "IMAP_HOST", "MAPAE_EMAIL_PROVIDER=smtp-imap");
      }
      throw new Error(`Unsupported MAPAE_EMAIL_PROVIDER: ${emailChoice}`);
    }
    registry.replace(selected);
  } else if (emailChoice === "mock") {
    registry.replace(registry.get("email", "mock-email")!);
  }

  // --- Verification ---
  const verificationChoice = env.MAPAE_VERIFICATION_PROVIDER;
  if (verificationChoice === "dns-txt") {
    registry.replace(
      createDnsTxtVerificationProvider({
        recordPrefix: env.DNS_TXT_PREFIX,
        txtKey: env.DNS_TXT_KEY,
      }),
    );
  } else if (verificationChoice && verificationChoice !== "mock") {
    throw new Error(`Unsupported MAPAE_VERIFICATION_PROVIDER: ${verificationChoice}`);
  }

  // --- Phone ---
  if (env.KOREAAITEL_API_KEY && env.KOREAAITEL_ACCOUNT_ID) {
    registry.register(
      createKoreaAiTelPhoneProvider({
        apiKey: env.KOREAAITEL_API_KEY,
        accountId: env.KOREAAITEL_ACCOUNT_ID,
        webhookUrl: env.KOREAAITEL_WEBHOOK_URL,
        baseUrl: env.KOREAAITEL_BASE_URL,
      }),
      { setDefault: !env.MAPAE_PHONE_PROVIDER || env.MAPAE_PHONE_PROVIDER === "koreaaitel" },
    );
  }
  const phoneChoice = env.MAPAE_PHONE_PROVIDER;
  if (phoneChoice && phoneChoice !== "mock") {
    const selected = registry.get("phone", phoneChoice);
    if (!selected) {
      if (phoneChoice === "koreaaitel") {
        requireEnv(env, "KOREAAITEL_API_KEY", "MAPAE_PHONE_PROVIDER=koreaaitel");
        requireEnv(env, "KOREAAITEL_ACCOUNT_ID", "MAPAE_PHONE_PROVIDER=koreaaitel");
      }
      throw new Error(`Unsupported MAPAE_PHONE_PROVIDER: ${phoneChoice}`);
    }
    registry.replace(selected);
  } else if (phoneChoice === "mock") {
    registry.replace(registry.get("phone", "mock-phone")!);
  }

  // --- Wallet ---
  if (env.STRIPE_SECRET_KEY && env.STRIPE_CARDHOLDER_ID) {
    registry.register(
      createStripeIssuingWalletProvider({
        secretKey: env.STRIPE_SECRET_KEY,
        cardholderId: env.STRIPE_CARDHOLDER_ID,
        currency: env.STRIPE_CURRENCY,
        defaultLimitCents: env.STRIPE_DEFAULT_LIMIT_CENTS
          ? Number(env.STRIPE_DEFAULT_LIMIT_CENTS)
          : undefined,
      }),
      { setDefault: !env.MAPAE_WALLET_PROVIDER || env.MAPAE_WALLET_PROVIDER === "stripe-issuing" },
    );
  }
  const walletChoice = env.MAPAE_WALLET_PROVIDER;
  if (walletChoice && walletChoice !== "mock") {
    const selected = registry.get("wallet", walletChoice);
    if (!selected) {
      if (walletChoice === "stripe-issuing") {
        requireEnv(env, "STRIPE_SECRET_KEY", "MAPAE_WALLET_PROVIDER=stripe-issuing");
        requireEnv(env, "STRIPE_CARDHOLDER_ID", "MAPAE_WALLET_PROVIDER=stripe-issuing");
      }
      throw new Error(`Unsupported MAPAE_WALLET_PROVIDER: ${walletChoice}`);
    }
    registry.replace(selected);
  } else if (walletChoice === "mock") {
    registry.replace(registry.get("wallet", "mock-wallet")!);
  }

  // --- Auth ---
  const authChoice = env.MAPAE_AUTH_PROVIDER;
  if (authChoice && authChoice !== "mock") {
    if (authChoice === "infisical") {
      registry.replace(
        createServiceAuthProvider(
          createInfisicalMachineIdentityConnector({
            siteUrl: env.INFISICAL_SITE_URL,
            adminToken: requireEnv(env, "INFISICAL_ADMIN_TOKEN", "MAPAE_AUTH_PROVIDER=infisical"),
            organizationId: requireEnv(
              env,
              "INFISICAL_ORGANIZATION_ID",
              "MAPAE_AUTH_PROVIDER=infisical",
            ),
            roleId: env.INFISICAL_ROLE_ID,
          }),
          options.keychain,
        ),
      );
    } else if (authChoice === "vault") {
      registry.replace(
        createServiceAuthProvider(
          createHashiCorpVaultConnector({
            address: requireEnv(env, "VAULT_ADDR", "MAPAE_AUTH_PROVIDER=vault"),
            roleId: requireEnv(env, "VAULT_ROLE_ID", "MAPAE_AUTH_PROVIDER=vault"),
            secretId: requireEnv(env, "VAULT_SECRET_ID", "MAPAE_AUTH_PROVIDER=vault"),
          }),
          options.keychain,
        ),
      );
    } else if (authChoice === "github") {
      registry.replace(
        createServiceAuthProvider(
          createGitHubAppConnector({
            appJwt: requireEnv(env, "GITHUB_APP_JWT", "MAPAE_AUTH_PROVIDER=github"),
            installationId: requireEnv(env, "GITHUB_INSTALLATION_ID", "MAPAE_AUTH_PROVIDER=github"),
          }),
          options.keychain,
        ),
      );
    } else if (authChoice === "slack") {
      registry.replace(
        createServiceAuthProvider(
          createSlackBotConnector({
            botToken: requireEnv(env, "SLACK_BOT_TOKEN", "MAPAE_AUTH_PROVIDER=slack"),
          }),
          options.keychain,
        ),
      );
    } else if (authChoice === "linear") {
      registry.replace(
        createServiceAuthProvider(
          createLinearAppConnector({
            clientId: requireEnv(env, "LINEAR_CLIENT_ID", "MAPAE_AUTH_PROVIDER=linear"),
            clientSecret: requireEnv(env, "LINEAR_CLIENT_SECRET", "MAPAE_AUTH_PROVIDER=linear"),
          }),
          options.keychain,
        ),
      );
    } else if (authChoice === "notion") {
      registry.replace(
        createServiceAuthProvider(
          createNotionIntegrationConnector({
            integrationToken: requireEnv(env, "NOTION_TOKEN", "MAPAE_AUTH_PROVIDER=notion"),
          }),
          options.keychain,
        ),
      );
    } else {
      throw new Error(`Unsupported MAPAE_AUTH_PROVIDER: ${authChoice}`);
    }
  }

  const activeProviders: Record<CapabilityKind, string> = {
    email: registry.get("email")?.providerId ?? "none",
    phone: registry.get("phone")?.providerId ?? "none",
    auth: registry.get("auth")?.providerId ?? "none",
    wallet: registry.get("wallet")?.providerId ?? "none",
    verification: registry.get("verification")?.providerId ?? "none",
  };

  const hasRealProvider = Object.values(activeProviders).some((id) => !id.startsWith("mock-"));

  return {
    registry,
    activeProviders,
    hasRealProvider,
  };
}
