import assert from "node:assert/strict";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { describe, it, onTestFinished, vi } from "vitest";
import type { IssueMapaeResult } from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createMapaeHttpServer,
  parseOrganizationApiKeys,
  type MapaeHttpServerOptions,
} from "./server.js";

const organizationApiKeys = { alpha: "alpha-key", beta: "beta-key" };
const { alpha, beta } = organizationApiKeys;
const apiKey = "admin-key";
const actor = { actorId: "operator" };

function issueRequest(organizationId: string) {
  return { ...actor, name: "Agent", sponsor: { organizationId, sponsorId: "owner" } };
}

async function startServer(options: MapaeHttpServerOptions) {
  const { server, controlPlane } = createMapaeHttpServer(options);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  onTestFinished(() => server[Symbol.asyncDispose]());
  const { port } = server.address() as AddressInfo;
  function request(path: string, key?: string, body?: unknown) {
    return fetch(`http://127.0.0.1:${port}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: key === undefined ? {} : { Authorization: `Bearer ${key}` },
      body: JSON.stringify(body),
    });
  }
  return { request, controlPlane };
}

describe("organization management keys", () => {
  it("requires authentication even without a global admin key", async () => {
    const { request, controlPlane } = await startServer({ organizationApiKeys });
    for (const key of [undefined, "wrong", alpha + "x", apiKey]) {
      assert.equal((await request("/v1/mapae", key, issueRequest("alpha"))).status, 401);
      assert.equal((await request("/v1/audit", key)).status, 401);
      assert.equal((await request("/v1/mapae/unknown/retry-revocation", key, actor)).status, 401);
    }
    assert.deepEqual(controlPlane.getAuditLog(), []);
  });

  it("limits issuance to the authenticated sponsor organization", async () => {
    const { request, controlPlane } = await startServer({ organizationApiKeys });
    for (const id of ["beta", "unknown"]) {
      assert.equal((await request("/v1/mapae", alpha, issueRequest(id))).status, 403);
    }
    assert.deepEqual(controlPlane.getAuditLog(), []);
    for (const [id, key] of Object.entries(organizationApiKeys)) {
      const response = await request("/v1/mapae", key, issueRequest(id));
      assert.equal(response.status, 201);
      const { record } = (await response.json()) as IssueMapaeResult;
      assert.equal(record.identity.sponsor.organizationId, id);
    }
  });

  it.each(["unknown", "other organization"])(
    "hides records and mutations for %s IDs",
    async (source) => {
      const { request, controlPlane } = await startServer({ organizationApiKeys });
      const record =
        source === "unknown" ? undefined : (await controlPlane.issue(issueRequest("beta"))).record;
      const id = record?.mapaeId ?? "unknown";
      const before = controlPlane.getAuditLog();
      const path = `/v1/mapae/${id}`;
      const read = await request(path, alpha);
      assert.equal(read.status, 404);
      assert.deepEqual(await read.json(), { error: "Mapae not found" });
      for (const action of ["reissue", "suspend", "resume", "revoke", "retry-revocation"]) {
        const response = await request(`${path}/${action}`, alpha, actor);
        assert.equal(response.status, 404);
        assert.deepEqual(await response.json(), { error: "Mapae not found" });
      }
      assert.deepEqual(controlPlane.getMapae(id), record);
      assert.deepEqual(controlPlane.getAuditLog(), before);
    },
  );

  it("requires an owned Mapae for organization audit reads", async () => {
    const { request, controlPlane } = await startServer({ organizationApiKeys });
    const a = await controlPlane.issue(issueRequest("alpha"));
    const b = await controlPlane.issue(issueRequest("beta"));
    controlPlane.rotateSigningKey("admin");
    for (const suffix of ["", "?mapaeId=", "?mapaeId=&mapaeId=control-plane"]) {
      assert.equal((await request("/v1/audit" + suffix, alpha)).status, 403);
    }
    for (const id of [b.record.mapaeId, "unknown", "control-plane"]) {
      const denied = await request(`/v1/audit?mapaeId=${id}`, alpha);
      assert.equal(denied.status, 404);
      assert.deepEqual(await denied.json(), { error: "Mapae not found" });
    }
    const id = a.record.mapaeId;
    const own = await request(`/v1/audit?mapaeId=${id}`, alpha);
    assert.equal(own.status, 200);
    assert.deepEqual(await own.json(), { events: controlPlane.getAuditLog(id) });
  });

  it("supports organization lifecycle actions and global administration together", async () => {
    const { request, controlPlane } = await startServer({ organizationApiKeys, apiKey });
    for (const [id, key] of Object.entries(organizationApiKeys)) {
      const response = await request("/v1/mapae", apiKey, issueRequest(id));
      assert.equal(response.status, 201);
      const { record } = (await response.json()) as IssueMapaeResult;
      const path = `/v1/mapae/${record.mapaeId}`;
      assert.equal((await request(path, key)).status, 200);
      for (const action of ["reissue", "suspend", "resume", "revoke"]) {
        assert.equal((await request(`${path}/${action}`, key, actor)).status, 200);
      }
      assert.equal((await request(path, apiKey)).status, 200);
      assert.equal((await request(`${path}/resume`, apiKey, actor)).status, 409);
    }
    const audit = await request("/v1/audit", apiKey);
    assert.equal(audit.status, 200);
    assert.equal(await audit.text(), JSON.stringify({ events: controlPlane.getAuditLog() }));
  });

  it("keeps verification, JWKS and A2A cards public", async () => {
    const { request, controlPlane } = await startServer({ organizationApiKeys, agentCards: {} });
    const { record, token } = await controlPlane.issue(issueRequest("alpha"));
    assert.equal((await request(`/v1/mapae/${record.mapaeId}`)).status, 401);
    assert.equal((await request("/.well-known/jwks.json")).status, 200);
    assert.equal((await request(`/a2a/${record.mapaeId}/.well-known/agent-card.json`)).status, 200);
    const verified = await request("/v1/verify", undefined, { token });
    assert.equal(((await verified.json()) as { valid: boolean }).valid, true);
  });

  it("validates retry requests before retrying a failed provider for the owner", async () => {
    const providers = createMockProviderRegistry();
    const email = providers.get("email");
    assert.ok(email);
    const revoke = vi.spyOn(email, "revoke").mockRejectedValueOnce(new Error("offline"));
    const { request, controlPlane } = await startServer({ organizationApiKeys, providers });
    const { record } = await controlPlane.issue({
      ...issueRequest("alpha"),
      capabilities: ["email"],
    });
    const path = `/v1/mapae/${record.mapaeId}/retry-revocation`;
    const { fanOut } = await controlPlane.revoke(record.mapaeId, actor);
    assert.equal(fanOut[0].ok, false);
    const before = controlPlane.getAuditLog();
    for (const body of [{}, { actorId: " " }, { ...actor, reason: 123 }]) {
      assert.equal((await request(path, alpha, body)).status, 400);
    }
    assert.equal((await request(path, beta, actor)).status, 404);
    assert.deepEqual(controlPlane.getAuditLog(), before);
    assert.equal(revoke.mock.calls.length, 1);
    const retry = { actorId: "owner", reason: "provider recovered" };
    const response = await request(path, alpha, retry);
    assert.equal(response.status, 200);
    const result = (await response.json()) as Awaited<
      ReturnType<typeof controlPlane.retryFailedRevocations>
    >;
    assert.equal(result.record.status, "revoked");
    assert.equal(result.fanOut[0].ok, true);
    assert.equal(revoke.mock.calls.length, 2);
    const event = controlPlane
      .getAuditLog(record.mapaeId)
      .find((item) => item.action === "mapae.revocation_retried");
    assert.equal(event?.actorId, retry.actorId);
    assert.equal(event?.detail?.reason, retry.reason);
  });

  it.each([undefined, apiKey])(
    "forwards retries and handles errors in local and single-key modes (%#)",
    async (key) => {
      const { request, controlPlane } = await startServer({ apiKey: key });
      const { record } = await controlPlane.issue(issueRequest("alpha"));
      const path = `/v1/mapae/${record.mapaeId}/retry-revocation`;
      const retry = vi.spyOn(controlPlane, "retryFailedRevocations");
      if (key) assert.equal((await request(path, undefined, actor)).status, 401);
      const body = { ...actor, reason: "retry" };
      assert.equal((await request(path, key, body)).status, 409);
      assert.deepEqual(retry.mock.calls, [[record.mapaeId, body]]);
      retry.mockRejectedValueOnce(new Error("private detail"));
      const failure = await request(path, key, body);
      assert.equal(failure.status, 500);
      assert.deepEqual(await failure.json(), { error: "Internal server error" });
    },
  );

  it("parses only nonempty organization key maps without disclosing input on error", () => {
    assert.equal(parseOrganizationApiKeys(undefined), undefined);
    assert.deepEqual(
      parseOrganizationApiKeys(JSON.stringify(organizationApiKeys)),
      organizationApiKeys,
    );
    for (const raw of [
      "",
      " ",
      "[]",
      "{}",
      "null",
      "false",
      '"secret"',
      '{"alpha":"secret",',
      '{"alpha":1}',
      '{"alpha":null}',
      '{"alpha":" "}',
      '{" ":"secret"}',
      '{"alpha":"secret","beta":"secret"}',
    ]) {
      assert.throws(
        () => parseOrganizationApiKeys(raw),
        (error: Error) => {
          assert.match(error.message, /MAPAE_ORG_API_KEYS/);
          assert.doesNotMatch(error.message, /secret/);
          return true;
        },
      );
    }
  });

  it("rejects empty configurations and collisions at startup", () => {
    const invalid: MapaeHttpServerOptions[] = [
      { apiKey: "" },
      { apiKey: "  " },
      { organizationApiKeys: {} },
      { organizationApiKeys: { " ": alpha } },
      { organizationApiKeys: { alpha: "" } },
      { organizationApiKeys: { alpha: " " } },
      { organizationApiKeys: { alpha, beta: alpha } },
      { organizationApiKeys, apiKey: beta },
      { organizationApiKeys: { alpha: apiKey + " " }, apiKey },
      { organizationApiKeys, apiKey: " " + alpha },
    ];
    for (const options of invalid) {
      assert.throws(() => createMapaeHttpServer(options));
    }
  });
});
