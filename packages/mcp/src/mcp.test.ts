import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { createMapaeSocketClient, startMapaeAgentDaemon } from "@agent-mapae/agent-socket";
import { MapaeControlPlane } from "@agent-mapae/core";
import { AgentKeychain } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createControlPlaneHolderContext,
  createLiveHolderContext,
  createMapaeMcpHandler,
  createSocketHolderContext,
  startStdioMcpServer,
} from "./index.js";

describe("@agent-mapae/mcp Holder server", () => {
  it("exposes strictly the 4 Holder tools and enforces revocation & secret isolation", async () => {
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: createMockProviderRegistry(),
    });
    const keychain = new AgentKeychain(cp);
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
      actorId: "usr_1",
      capabilities: ["email", "wallet"],
    });

    const rawSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    await keychain.storeTotpSeed(issued.record.mapaeId, "github", rawSeed);

    const holder = createControlPlaneHolderContext({
      controlPlane: cp,
      mapaeId: issued.record.mapaeId,
      getToken: () => issued.token,
      keychain,
    });
    const handle = createMapaeMcpHandler(holder);

    const init = await handle({ jsonrpc: "2.0", id: 1, method: "initialize" });
    assert.ok(init?.result);
    assert.equal(
      (init.result as { serverInfo: { name: string } }).serverInfo.name,
      "agent-mapae-mcp",
    );

    const listed = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    assert.ok(listed?.result);
    const toolNames = (listed.result as { tools: Array<{ name: string }> }).tools.map(
      (t) => t.name,
    );
    assert.deepEqual(toolNames, [
      "mapae_whoami",
      "mapae_present",
      "mapae_verify",
      "mapae_get_totp",
    ]);
    assert.equal(toolNames.includes("mapae_issue"), false);
    assert.equal(toolNames.includes("mapae_revoke"), false);

    // Rejects unauthorized admin tool call
    const adminCall = await handle({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "mapae_revoke", arguments: {} },
    });
    assert.equal(adminCall?.error?.code, -32601);

    // whoami
    const whoamiRes = await handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "mapae_whoami", arguments: {} },
    });
    assert.ok(whoamiRes?.result);
    const whoamiText = (whoamiRes.result as { content: Array<{ text: string }> }).content[0].text;
    assert.equal(whoamiText.includes(rawSeed), false);
    assert.equal(JSON.parse(whoamiText).usable, true);

    // present + verify
    const presentRes = await handle({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "mapae_present", arguments: {} },
    });
    assert.ok(presentRes?.result);
    const presented = JSON.parse(
      (presentRes.result as { content: Array<{ text: string }> }).content[0].text,
    ) as { token: string };
    assert.equal(presented.token, issued.token);

    const verifyRes = await handle({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "mapae_verify", arguments: { token: presented.token } },
    });
    assert.ok(verifyRes?.result);
    assert.equal(
      JSON.parse((verifyRes.result as { content: Array<{ text: string }> }).content[0].text).valid,
      true,
    );

    // get_totp returns 6-digit code without leaking rawSeed
    const totpRes = await handle({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "mapae_get_totp", arguments: { service: "github" } },
    });
    assert.ok(totpRes?.result);
    const totpText = (totpRes.result as { content: Array<{ text: string }> }).content[0].text;
    assert.equal(totpText.includes(rawSeed), false);
    assert.match(JSON.parse(totpText).code, /^\d{6}$/);

    // Revoking Mapae blocks both present and get_totp
    await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    const postRevokePresent = await handle({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "mapae_present", arguments: {} },
    });
    assert.ok(postRevokePresent?.result);
    assert.equal((postRevokePresent.result as { isError?: boolean }).isError, true);

    const postRevokeTotp = await handle({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "mapae_get_totp", arguments: { service: "github" } },
    });
    assert.ok(postRevokeTotp?.result);
    assert.equal((postRevokeTotp.result as { isError?: boolean }).isError, true);
  });

  it("frames JSON-RPC lines cleanly over stdio streams", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const holder = createControlPlaneHolderContext({
      controlPlane: cp,
      mapaeId: issued.record.mapaeId,
      getToken: () => issued.token,
    });

    const input = new PassThrough();
    const output = new PassThrough();
    const lines: string[] = [];
    output.on("data", (chunk) => lines.push(chunk.toString("utf8")));

    const server = startStdioMcpServer(holder, { input, output });
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" })}\n`);
    await new Promise((r) => setTimeout(r, 20));
    server.close();

    const parsed = JSON.parse(lines.join("").trim()) as {
      id: number;
      result: Record<string, unknown>;
    };
    assert.equal(parsed.id, 1);
    assert.deepEqual(parsed.result, {});
  });

  it("enforces expiry, remote revocation, otpauth URIs, and whoami status in live holder mode", async () => {
    let now = new Date("2026-01-01T00:00:00Z");
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      clock: () => now,
    });
    const issued = await cp.issue({
      name: "LiveAgent",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      ttlSeconds: 300,
    });

    const live = createLiveHolderContext({
      token: issued.token,
      serverUrl: "https://cp.example.test",
      env: {
        MAPAE_TOTP_SEED_GITHUB:
          "otpauth://totp/Acme:zero?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme",
      },
      clock: () => now,
      fetch: async (url) => {
        if (String(url).endsWith("/v1/verify")) {
          const verified = await cp.verify(issued.token);
          return new Response(JSON.stringify(verified), { status: 200 });
        }
        return new Response(JSON.stringify(cp.getJwks()), { status: 200 });
      },
    });

    const who = await live.whoami();
    assert.equal(who.status, "active");
    assert.equal(who.usable, true);

    const otp = await live.getTotp("github");
    assert.match(otp.code, /^\d{6}$/);

    // Revoking remotely blocks live present() and getTotp()
    await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
    await assert.rejects(() => live.present(), /revoked/);
    await assert.rejects(() => live.getTotp("github"), /revoked/);

    // Expired token is also rejected even without remote call
    now = new Date("2026-01-01T01:00:00Z");
    const whoExpired = await live.whoami();
    assert.equal(whoExpired.status, "expired");
    assert.equal(whoExpired.usable, false);
    await assert.rejects(() => live.getTotp("github"), /expired/);
  });

  it("serves Holder tools from the Mapae agent daemon socket without holding secrets", async () => {
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.test",
      providers: createMockProviderRegistry(),
    });
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const rawSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const dir = await mkdtemp(join(tmpdir(), "mapae-mcp-sock-"));
    const daemon = await startMapaeAgentDaemon({
      socketPath: join(dir, "agent.sock"),
      token: issued.token,
      totpSeeds: { github: rawSeed },
      serverUrl: "https://cp.test",
      fetch: async () => Response.json(await cp.verify(issued.token)),
    });
    try {
      const holder = createSocketHolderContext({
        client: createMapaeSocketClient({ socketPath: daemon.socketPath }),
        jwksUrl: "https://cp.test/.well-known/jwks.json",
        fetch: async () => Response.json(cp.getJwks()),
      });
      const handle = createMapaeMcpHandler(holder);
      const call = async (name: string, args: Record<string, unknown> = {}) => {
        const res = await handle({
          jsonrpc: "2.0",
          id: name,
          method: "tools/call",
          params: { name, arguments: args },
        });
        return res?.result as { isError?: boolean; content: Array<{ text: string }> };
      };

      const who = await call("mapae_whoami");
      assert.equal(JSON.parse(who.content[0].text).mapaeId, issued.record.mapaeId);
      const presented = await call("mapae_present");
      assert.equal(JSON.parse(presented.content[0].text).token, issued.token);
      const otp = await call("mapae_get_totp", { service: "github" });
      assert.match(JSON.parse(otp.content[0].text).code, /^\d{6}$/);
      assert.equal(otp.content[0].text.includes(rawSeed), false);
      const verified = await call("mapae_verify", { token: issued.token });
      assert.equal(JSON.parse(verified.content[0].text).valid, true);

      await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
      const refused = await call("mapae_get_totp", { service: "github" });
      assert.equal(refused.isError, true);
      assert.match(refused.content[0].text, /revoked/);
    } finally {
      await daemon.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
