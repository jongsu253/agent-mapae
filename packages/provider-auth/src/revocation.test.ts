import assert from "node:assert/strict";
import { describe, it } from "vitest";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import {
  AgentKeychain,
  InMemorySecretVault,
  createGitHubAppConnector,
  createGoogleServiceAccountConnector,
  createHashiCorpVaultConnector,
  createInfisicalMachineIdentityConnector,
  createLinearAppConnector,
  createServiceAuthProvider,
  createSlackBotConnector,
  type FetchLike,
  type ServiceAccountConnector,
} from "./index.js";

const token = "test-private-value";
const unexpectedFetch: FetchLike = async () => assert.fail("unexpected request");
const action = { actorId: "operator" };

function github(revoke: FetchLike) {
  return createGitHubAppConnector({
    appJwt: "test-jwt",
    installationId: "123",
    fetch: async (url, init) =>
      init?.method === "POST" ? Response.json({ token }) : revoke(url, init),
  });
}

async function setup(connector: ServiceAccountConnector, maxRevocationAttempts?: number) {
  const providers = new ProviderRegistry();
  const cp = new MapaeControlPlane({ issuer: "https://mapae.test", providers });
  const vault = new InMemorySecretVault();
  const keychain = new AgentKeychain(cp, vault);
  const provider = createServiceAuthProvider(connector, keychain, { maxRevocationAttempts });
  providers.register(provider);
  const {
    record: { mapaeId },
  } = await cp.issue({
    ...action,
    name: "Agent",
    sponsor: { organizationId: "org", sponsorId: "sponsor" },
    capabilities: ["auth"],
  });
  await keychain.storeTotpSeed(mapaeId, "test", "JBSWY3DPEHPK3PXP");
  return { cp, vault, keychain, mapaeId, provider };
}

describe("service credential revocation", () => {
  it("does not report success on a retry after the credential was purged", async () => {
    const { cp, vault, mapaeId, provider } = await setup(
      github(async () => new Response(null, { status: 503 })),
    );
    const {
      fanOut: [failure],
    } = await cp.revoke(mapaeId, action);
    assert.equal(failure.ok, false);
    assert.deepEqual(vault.listPrefix(""), []);
    await assert.rejects(provider.revoke(mapaeId, failure.binding), /manual/i);
    const retry = await cp.retryFailedRevocations(mapaeId, action);
    assert.equal(retry.record.capabilities.auth?.status, "failed");
    assert.match(retry.fanOut[0].error!, /manual/i);
  });

  it("retries a transient failure with the same credential before purging", async () => {
    const credentials: (string | null)[] = [];
    const { cp, vault, mapaeId } = await setup(
      github(async (_, init) => {
        credentials.push(new Headers(init?.headers).get("authorization"));
        return new Response(null, { status: credentials.length === 1 ? 503 : 204 });
      }),
    );
    const { fanOut } = await cp.revoke(mapaeId, action);
    assert.equal(fanOut[0].ok, true);
    assert.deepEqual(credentials, [`Bearer ${token}`, `Bearer ${token}`]);
    assert.deepEqual(vault.listPrefix(""), []);
  });

  it("bounds retries and keeps echoed credentials out of failures and audit events", async () => {
    let calls = 0;
    const { cp, vault, mapaeId } = await setup(
      github(async () => {
        calls++;
        return new Response(token, { status: 500, statusText: token });
      }),
      3,
    );
    const result = await cp.revoke(mapaeId, action);
    assert.equal(result.fanOut[0].ok, false);
    assert.equal(JSON.stringify([result, cp.getAuditLog(mapaeId)]).includes(token), false);
    assert.equal(calls, 3);
    assert.deepEqual(vault.listPrefix(""), []);
  });

  it("retries only the local purge after a confirmed remote revoke", async () => {
    let calls = 0;
    const connector = github(async () => {
      calls++;
      return new Response(null, { status: 204 });
    });
    const { cp, vault, mapaeId, keychain } = await setup(connector);
    const remove = vault.delete.bind(vault);
    vault.delete = (key) => {
      if (key.startsWith("totp:")) throw new Error("vault temporarily unavailable");
      remove(key);
    };
    const {
      fanOut: [failure],
    } = await cp.revoke(mapaeId, action);
    assert.equal(failure.ok, false);
    assert.deepEqual(vault.listPrefix(""), [`totp:${mapaeId}:test`]);
    const pending = await cp.retryFailedRevocations(mapaeId, action);
    assert.equal(pending.fanOut[0].ok, false);
    assert.equal(pending.fanOut[0].error, failure.error);
    vault.delete = remove;
    const retry = createServiceAuthProvider(connector, keychain);
    const binding = await retry.revoke(mapaeId, JSON.parse(JSON.stringify(failure.binding)));
    assert.equal(binding.status, "revoked");
    assert.equal(binding.error, undefined);
    assert.equal(calls, 1);
    assert.deepEqual(vault.listPrefix(""), []);
  });

  it("rejects unsafe attempt limits", () => {
    for (const maxRevocationAttempts of [0, -1, 1.2, 4, Infinity, NaN]) {
      assert.throws(
        () =>
          createServiceAuthProvider(
            github(async () => new Response()),
            undefined,
            { maxRevocationAttempts },
          ),
        RangeError,
      );
    }
  });

  it.each([
    { status: 403, retryAfter: undefined },
    { status: 429, retryAfter: "60" },
  ])("does not immediately repeat an HTTP $status rejection", async ({ status, retryAfter }) => {
    let calls = 0;
    const { cp, mapaeId, vault } = await setup(
      github(async () => {
        calls++;
        return new Response(null, {
          status,
          headers: retryAfter ? { "Retry-After": retryAfter } : undefined,
        });
      }),
    );
    const { fanOut } = await cp.revoke(mapaeId, action);
    assert.equal(fanOut[0].ok, false);
    assert.equal(calls, 1);
    assert.deepEqual(vault.listPrefix(""), []);
  });

  it.each([1, 2])("limits transport failures to %i attempts", async (attempts) => {
    let calls = 0;
    const { cp, mapaeId, vault } = await setup(
      github(async () => {
        calls++;
        throw new TypeError(token);
      }),
      attempts,
    );
    const result = await cp.revoke(mapaeId, action);
    assert.equal(result.fanOut[0].ok, false);
    assert.equal(JSON.stringify([result, cp.getAuditLog(mapaeId)]).includes(token), false);
    assert.equal(calls, attempts);
    assert.deepEqual(vault.listPrefix(""), []);
  });

  it("requires manual verification for missing credentials across token connectors", async () => {
    const connectors = [
      createGoogleServiceAccountConnector({
        clientEmail: "test@example.org",
        privateKeyPem: "unused",
        scopes: [],
        fetch: unexpectedFetch,
      }),
      createHashiCorpVaultConnector({
        address: "https://vault.test",
        roleId: "role",
        secretId: "sid",
        fetch: unexpectedFetch,
      }),
      createLinearAppConnector({ clientId: "cid", clientSecret: "test", fetch: unexpectedFetch }),
      createSlackBotConnector({ botToken: token, revokeSharedToken: true, fetch: unexpectedFetch }),
    ];
    for (const connector of connectors) {
      const binding = {
        kind: "auth",
        providerId: connector.service,
        status: "failed",
        updatedAt: "",
      } as const;
      await assert.rejects(connector.revoke(binding), /manual/i);
    }
  });

  it.each([false, true])(
    "does not repeat a shared Slack token revoke (enabled: %s)",
    async (revokeSharedToken) => {
      let calls = 0;
      const connector = createSlackBotConnector({
        botToken: token,
        revokeSharedToken,
        fetch: async (url) => {
          if (String(url).endsWith("/auth.test")) return Response.json({ ok: true });
          calls++;
          return new Response(null, { status: 503 });
        },
      });
      const { cp, mapaeId, vault, provider } = await setup(connector);
      const {
        fanOut: [result],
      } = await cp.revoke(mapaeId, action);
      assert.equal(result.ok, !revokeSharedToken);
      assert.deepEqual(vault.listPrefix(""), []);
      if (revokeSharedToken) {
        await assert.rejects(provider.revoke(mapaeId, result.binding), /manual/i);
      }
      assert.equal(calls, revokeSharedToken ? 1 : 0);
    },
  );

  it("can recover an Infisical identity from its external reference alone", async () => {
    const deleted: string[] = [];
    const connector = createInfisicalMachineIdentityConnector({
      siteUrl: "https://identity.test",
      adminToken: "admin",
      organizationId: "org",
      fetch: async (url) => {
        deleted.push(String(url));
        return new Response(null, { status: 404 });
      },
    });
    const binding = {
      kind: "auth",
      providerId: "auth-infisical",
      status: "failed",
      updatedAt: "",
    } as const;
    await assert.rejects(connector.revoke(binding), /manual/i);
    await connector.revoke({ ...binding, externalRef: "infisical:identity:id-1" });
    assert.deepEqual(deleted, ["https://identity.test/api/v1/identities/id-1"]);
  });

  it("allows Infisical retries by identity ID after deleting its local credentials", async () => {
    let calls = 0;
    const connector = createInfisicalMachineIdentityConnector({
      adminToken: "admin",
      organizationId: "org",
      fetch: async (url, init) => {
        if (init?.method === "DELETE") {
          assert.ok(String(url).endsWith("/identities/id-1"));
          calls++;
          return new Response(null, { status: calls === 1 ? 503 : 204 });
        }
        return Response.json({ identity: { id: "id-1" }, clientSecret: token });
      },
    });
    const { cp, mapaeId, vault } = await setup(connector);
    const {
      fanOut: [failure],
    } = await cp.revoke(mapaeId, action);
    assert.equal(failure.ok, false);
    assert.equal(calls, 1);
    assert.deepEqual(vault.listPrefix(""), []);
    const retry = await cp.retryFailedRevocations(mapaeId, action);
    assert.equal(retry.record.capabilities.auth?.status, "revoked");
    assert.equal(calls, 2);
  });
});
