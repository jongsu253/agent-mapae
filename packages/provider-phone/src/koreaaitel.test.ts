import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MapaeControlPlane, ProviderRegistry } from "@agent-mapae/core";
import { createKoreaAiTelPhoneProvider, type FetchLike } from "./index.js";

const badRequestFetch: FetchLike = async () => new Response("bad request", { status: 400 });

describe("Korea AI Tel phone provider", () => {
  it("picks an available number, suspends via PUT, and revokes idempotently", async () => {
    const calls: Array<{ method: string; url: string; body?: unknown }> = [];
    let released = false;

    const fetch: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = init?.method ?? "GET";
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      calls.push({ method, url, body });

      if (method === "GET" && url.endsWith("/numbers/available")) {
        return new Response(JSON.stringify({ numbers: ["070-1234-5678"] }), { status: 200 });
      }
      if (method === "POST" && url.endsWith("/numbers")) {
        return new Response(JSON.stringify({ number: "070-1234-5678" }), { status: 201 });
      }
      if (method === "PUT" && url.endsWith("/numbers/070-1234-5678")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (method === "DELETE" && url.endsWith("/numbers/070-1234-5678")) {
        const status = released ? 404 : 204;
        released = true;
        return new Response(null, { status });
      }
      if (method === "GET" && url.endsWith("/numbers/070-1234-5678")) {
        return new Response(released ? null : JSON.stringify({ number: "070-1234-5678" }), {
          status: released ? 404 : 200,
        });
      }
      return new Response(null, { status: 500 });
    };

    const provider = createKoreaAiTelPhoneProvider({
      apiKey: "ktel_test",
      accountId: "acc_1",
      webhookUrl: "https://agent.example/voice",
      fetch,
    });
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: new ProviderRegistry().register(provider),
    });

    const issued = await cp.issue({
      name: "VoiceAgent",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      capabilities: ["phone"],
    });

    const binding = issued.record.capabilities.phone!;
    assert.equal(binding.externalRef, "070-1234-5678");
    assert.equal(binding.status, "active");

    const suspended = await cp.suspend(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(suspended.record.capabilities.phone?.status, "suspended");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, suspended.record.capabilities.phone!),
      "suspended",
    );

    const revoked = await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    assert.equal(revoked.record.capabilities.phone?.status, "revoked");
    assert.equal(
      await provider.getStatus(issued.record.mapaeId, revoked.record.capabilities.phone!),
      "revoked",
    );

    // Idempotent second revoke on 404
    const secondRevoke = await provider.revoke(
      issued.record.mapaeId,
      revoked.record.capabilities.phone!,
    );
    assert.equal(secondRevoke.status, "revoked");
    assert.ok(calls.some((c) => c.method === "PUT"));
  });

  it("uses explicit number without querying available pool and propagates errors", async () => {
    const provider = createKoreaAiTelPhoneProvider({
      apiKey: "ktel_test",
      accountId: "acc_1",
      fetch: badRequestFetch,
    });

    await assert.rejects(
      () =>
        provider.provision({
          mapaeId: "mapae_1",
          identity: {
            agentId: "agt_1",
            name: "Voice",
            publicKey: "ed25519:x",
            sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
            createdAt: new Date().toISOString(),
          },
          config: { number: "070-9999-0000" },
        }),
      /Korea AI Tel provision failed: 400/,
    );
  });
});
