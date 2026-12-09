import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import {
  AgentKeychain,
  InMemorySecretVault,
  createGitHubAppConnector,
  createGoogleServiceAccountConnector,
  createHashiCorpVaultConnector,
  createKeychainAuthProvider,
  createLinearAppConnector,
  createNotionIntegrationConnector,
  createServiceAuthProvider,
  createSlackBotConnector,
  generateTotp,
  parseOtpAuthUri,
  verifyTotp,
  type FetchLike,
} from "./index.js";

describe("RFC 6238 TOTP 2FA", () => {
  it("matches the official RFC 6238 SHA-1 test vector at t=59s", () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
    assert.equal(generateTotp(secret, { timestampMs: 59_000, digits: 8 }).code, "94287082");
    assert.equal(generateTotp(secret, { timestampMs: 59_000, digits: 6 }).code, "287082");
    assert.equal(verifyTotp(secret, "287082", { timestampMs: 59_000 }), true);
    assert.equal(verifyTotp(secret, "000000", { timestampMs: 59_000 }), false);
  });

  it("parses otpauth URIs", () => {
    const parsed = parseOtpAuthUri(
      "otpauth://totp/Example:agent@acme.example?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30&algorithm=SHA256",
    );
    assert.equal(parsed.secret, "JBSWY3DPEHPK3PXP");
    assert.equal(parsed.issuer, "Example");
    assert.equal(parsed.algorithm, "sha256");
  });
});

describe("AgentKeychain gated by Mapae lifecycle", () => {
  it("issues 2FA codes while active and purges all secrets on revoke", async () => {
    const vault = new InMemorySecretVault();
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const keychain = new AgentKeychain(cp, vault);

    const cpWithAuth = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(createKeychainAuthProvider(keychain)),
    });
    const keychainBound = new AgentKeychain(cpWithAuth, vault);

    const issued = await cpWithAuth.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["auth"],
    });

    await keychainBound.storeTotpSeed(issued.record.mapaeId, "github", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    await keychainBound.storeCredential(issued.record.mapaeId, "api", "super-secret-value");

    const otp = await keychainBound.issueTotpCode(issued.record.mapaeId, "github", {
      timestampMs: 59_000,
    });
    assert.equal(otp.code, "287082");
    assert.equal(await keychainBound.getCredential(issued.record.mapaeId, "api"), "super-secret-value");

    // Raw seed/secret never appears in MapaeRecord
    assert.equal(JSON.stringify(issued.record).includes("GEZDGNBVGY3TQOJQ"), false);
    assert.equal(JSON.stringify(issued.record).includes("super-secret-value"), false);

    // Suspended Mapae blocks secret access
    await cpWithAuth.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    await assert.rejects(
      () => keychainBound.issueTotpCode(issued.record.mapaeId, "github"),
      /not usable/,
    );

    // Kill-switch revoke purges vault entries
    await cpWithAuth.resume(issued.record.mapaeId, { actorId: "usr_1" });
    await cpWithAuth.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(vault.get(`totp:${issued.record.mapaeId}:github`), undefined);
    assert.equal(vault.get(`cred:${issued.record.mapaeId}:api`), undefined);
  });
});

describe("Developer service auth connectors", () => {
  it("connects GitHub, Slack, Linear, Notion, Google SA, and Vault without leaking tokens into metadata", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    const mockFetch: FetchLike = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/access_tokens")) {
        return new Response(JSON.stringify({ token: "ghs_test", expires_at: "2026-12-10T00:00:00Z" }), { status: 201 });
      }
      if (url.includes("slack.com/api/auth.test")) {
        return new Response(JSON.stringify({ ok: true, team_id: "T1", bot_id: "B1", user_id: "U1" }), { status: 200 });
      }
      if (url.includes("linear.app/oauth/token")) {
        return new Response(JSON.stringify({ access_token: "lin_test" }), { status: 200 });
      }
      if (url.includes("notion.com/v1/users/me")) {
        return new Response(JSON.stringify({ id: "bot_1", name: "AgentBot" }), { status: 200 });
      }
      if (url.includes("oauth2.googleapis.com/token")) {
        return new Response(JSON.stringify({ access_token: "ya29.test" }), { status: 200 });
      }
      if (url.includes("/v1/auth/approle/login")) {
        return new Response(JSON.stringify({ auth: { client_token: "hvs.test", lease_duration: 3600 } }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const connectors = [
      createGitHubAppConnector({ appJwt: "jwt", installationId: "123", fetch: mockFetch }),
      createSlackBotConnector({ botToken: "xoxb-test", fetch: mockFetch }),
      createLinearAppConnector({ clientId: "cid", clientSecret: "csec", fetch: mockFetch }),
      createNotionIntegrationConnector({ integrationToken: "ntn_test", fetch: mockFetch }),
      createGoogleServiceAccountConnector({
        clientEmail: "bot@proj.iam.gserviceaccount.com",
        privateKeyPem,
        scopes: ["https://www.googleapis.com/auth/drive.readonly"],
        fetch: mockFetch,
      }),
      createHashiCorpVaultConnector({
        address: "https://vault.example",
        roleId: "role_1",
        secretId: "sec_1",
        fetch: mockFetch,
      }),
    ];

    for (const connector of connectors) {
      const vault = new InMemorySecretVault();
      const registry = new ProviderRegistry();
      const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers: registry });
      const keychain = new AgentKeychain(cp, vault);
      registry.register(createServiceAuthProvider(connector, keychain));

      const issued = await cp.issue({
        name: "Zero",
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
        capabilities: ["auth"],
      });

      const binding = issued.record.capabilities.auth!;
      assert.equal(binding.status, "active");
      assert.equal(binding.metadata?.service, connector.service);
      assert.equal(binding.metadata?.storedInKeychain, true);

      // Secret is in vault, never in metadata
      const serialized = JSON.stringify(binding);
      for (const secret of ["ghs_test", "xoxb-test", "lin_test", "ntn_test", "ya29.test", "hvs.test"]) {
        assert.equal(serialized.includes(secret), false);
      }
      assert.ok(await keychain.getCredential(issued.record.mapaeId, connector.service));

      const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
      assert.equal(revoked.record.capabilities.auth?.status, "revoked");
      assert.equal(vault.get(`cred:${issued.record.mapaeId}:${connector.service}`), undefined);
    }
  });
});
