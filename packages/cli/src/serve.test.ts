import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it, onTestFinished, vi } from "vitest";
import { openEncryptedStore, type IssueMapaeResult } from "@agent-mapae/core";
import { createServerFromEnv, type EnvRecord } from "./env.js";

function config() {
  const dir = mkdtempSync(join(tmpdir(), "mapae-serve-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  return {
    MAPAE_STORE_PATH: join(dir, "state.sqlite"),
    MAPAE_STORE_KEY: randomBytes(32).toString("base64"),
    MAPAE_ORG_API_KEYS: JSON.stringify({ alpha: "key-a", beta: "key-b" }),
  };
}

async function listen(server: Server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  onTestFinished(async () => {
    if (server.listening) await server[Symbol.asyncDispose]();
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return `http://127.0.0.1:${address.port}`;
}

async function start(env: EnvRecord) {
  const { server } = createServerFromEnv(env);
  const url = await listen(server);
  const request = async (path: string, body?: unknown, key = "key-a") =>
    fetch(url + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { Authorization: "Bearer " + key },
      body: JSON.stringify(body),
    });
  return { request, close: () => server[Symbol.asyncDispose]() };
}

const actor = { actorId: "owner" };
const identity = {
  ...actor,
  name: "Demo",
  sponsor: { organizationId: "alpha", sponsorId: "owner" },
};

describe("serve configuration", () => {
  it("rejects incomplete storage, shared encryption keys and unsafe startup settings", () => {
    const env = config();
    for (const overrides of [
      { MAPAE_STORE_KEY: undefined },
      { MAPAE_STORE_PATH: undefined },
      { MAPAE_ORG_API_KEYS: undefined, MAPAE_ALLOW_UNAUTHENTICATED: "true" },
      { MAPAE_API_KEY: env.MAPAE_STORE_KEY },
      { MAPAE_ORG_API_KEYS: JSON.stringify({ alpha: env.MAPAE_STORE_KEY }) },
      { MAPAE_PROVIDER_TIMEOUT_MS: "0" },
    ]) {
      assert.throws(
        () => createServerFromEnv({ ...env, ...overrides }),
        /MAPAE_|providerTimeoutMs/,
      );
    }
    assert.throws(() => createServerFromEnv({ HOST: "0.0.0.0" }), /MAPAE_API_KEY/);
    assert.throws(
      () => createServerFromEnv({ MAPAE_VERIFICATION_PROVIDER: "dns-txt" }),
      /MAPAE_API_KEY/,
    );
  });

  it("restores a scoped issuer and retries only the failed provider across restarts", async () => {
    const calls: string[] = [];
    let deletes = 0;
    const vendor = await listen(
      createServer((req, res) => {
        calls.push(`${req.method} ${req.url}`);
        res.setHeader("content-type", "application/json");
        if (req.url === "/v1/issuing/cards") {
          res.end(JSON.stringify({ id: "card-1", status: "active" }));
        } else if (req.url === "/v1/issuing/cards/card-1") {
          res.end(JSON.stringify({ status: "canceled" }));
        } else if (req.url === "/api/v1/identities") {
          res.end(JSON.stringify({ identity: { id: "identity-1" } }));
        } else if (req.url === "/api/v1/identities/identity-1" && req.method === "DELETE") {
          res.writeHead(++deletes === 1 ? 503 : 204).end();
        } else if (req.url === "/api/v1/auth/universal-auth/identities/identity-1") {
          res.end("{}");
        } else if (req.url === "/api/v1/auth/universal-auth/identities/identity-1/client-secrets") {
          res.end(JSON.stringify({ clientSecret: "local-secret" }));
        } else {
          res.writeHead(400).end();
        }
      }),
    );
    const localFetch = globalThis.fetch;
    const redirect = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.origin === "https://api.stripe.com") return localFetch(vendor + url.pathname, init);
      assert.equal(url.hostname, "127.0.0.1");
      return localFetch(input, init);
    });
    onTestFinished(() => redirect.mockRestore());
    const env = {
      ...config(),
      MAPAE_AUTH_PROVIDER: "infisical",
      INFISICAL_SITE_URL: vendor,
      INFISICAL_ADMIN_TOKEN: "local",
      INFISICAL_ORGANIZATION_ID: "test",
      MAPAE_WALLET_PROVIDER: "stripe-issuing",
      STRIPE_SECRET_KEY: "local",
      STRIPE_CARDHOLDER_ID: "test",
    };
    const first = await start(env);
    const response = await first.request("/v1/mapae", {
      ...identity,
      capabilities: ["wallet", "auth"],
    });
    assert.equal(response.status, 201);
    const { record, token, partialFailures } = (await response.json()) as IssueMapaeResult;
    assert.deepEqual(partialFailures, []);
    const path = "/v1/mapae/" + record.mapaeId;
    await first.close();
    assert.ok(!readFileSync(env.MAPAE_STORE_PATH).includes("local-secret"));
    const store = openEncryptedStore(env.MAPAE_STORE_PATH, env.MAPAE_STORE_KEY);
    try {
      assert.equal(store.vault.listPrefix("binding:").length, 1);
    } finally {
      store.close();
    }
    const second = await start(env);
    assert.equal((await second.request(path, undefined, "key-b")).status, 404);
    const verify = await second.request("/v1/verify", { token });
    assert.equal(((await verify.json()) as { valid: boolean }).valid, true);
    const revoked = await second.request(path + "/revoke", actor);
    assert.equal(revoked.status, 200);
    assert.equal(
      ((await revoked.json()) as IssueMapaeResult).record.capabilities.auth?.status,
      "failed",
    );
    await second.close();
    const third = await start(env);
    const retry = await third.request(path + "/retry-revocation", actor);
    assert.equal(retry.status, 200);
    const result = (await retry.json()) as {
      record: IssueMapaeResult["record"];
      fanOut: { kind: string; ok: boolean }[];
    };
    assert.equal(result.record.status, "revoked");
    assert.equal(result.record.capabilities.auth?.status, "revoked");
    assert.deepEqual(
      result.fanOut.map(({ kind, ok }) => [kind, ok]),
      [["auth", true]],
    );
    assert.equal(calls.filter((c) => c === "POST /v1/issuing/cards/card-1").length, 1);
    assert.equal(deletes, 2);
    await third.close();
    const recovered = openEncryptedStore(env.MAPAE_STORE_PATH, env.MAPAE_STORE_KEY);
    try {
      assert.deepEqual(recovered.vault.listPrefix(""), []);
      assert.equal(recovered.load()?.records[0].status, "revoked");
      assert.ok(
        recovered.load()?.auditLog.some((event) => event.action === "mapae.revocation_retried"),
      );
    } finally {
      recovered.close();
    }
  });
});
