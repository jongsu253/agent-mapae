import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import { AgentKeychain, InMemorySecretVault } from "@agent-mapae/provider-auth";
import { loadProvidersFromEnv } from "./env.js";

describe("loadProvidersFromEnv", () => {
  it("defaults to mock providers when no env vars are set", () => {
    const { activeProviders } = loadProvidersFromEnv({});
    assert.deepEqual(activeProviders, {
      email: "mock-email",
      phone: "mock-phone",
      auth: "mock-auth",
      wallet: "mock-wallet",
      verification: "mock-verification",
    });
  });

  it("loads coexisting email providers and activates the selected default", () => {
    const { registry, activeProviders } = loadProvidersFromEnv({
      RESEND_API_KEY: "re_test",
      AGENTMAIL_API_KEY: "am_test",
      MAPAE_EMAIL_PROVIDER: "agentmail",
      MAPAE_VERIFICATION_PROVIDER: "dns-txt",
    });

    assert.equal(activeProviders.email, "agentmail");
    assert.equal(activeProviders.verification, "dns-txt");
    assert.equal(registry.has("email", "resend"), true);
    assert.equal(registry.has("email", "agentmail"), true);
    assert.equal(registry.has("email", "mock-email"), true);
  });

  it("throws a clear configuration error when selected provider lacks required env vars", () => {
    assert.throws(
      () => loadProvidersFromEnv({ MAPAE_WALLET_PROVIDER: "stripe-issuing" }),
      /STRIPE_SECRET_KEY/,
    );
  });

  it("wires AgentKeychain into auth providers when passed in options", () => {
    const registry = new ProviderRegistry();
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
    const keychain = new AgentKeychain(cp, new InMemorySecretVault());

    const res = loadProvidersFromEnv(
      { MAPAE_AUTH_PROVIDER: "slack", SLACK_BOT_TOKEN: "xoxb-test" },
      { registry, keychain },
    );
    assert.equal(res.activeProviders.auth, "auth-slack");
    assert.equal(res.hasRealProvider, true);
  });
});
