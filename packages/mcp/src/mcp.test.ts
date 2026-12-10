import { describe, it } from "vitest";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { createMapaeSocketClient, startMapaeAgentDaemon } from "@agent-mapae/agent-socket";
import { generateKeyPairSync, sign as signBytes, type KeyObject } from "node:crypto";
import {
  MapaeControlPlane,
  buildAgentSignaturePayload,
  createMemoryReplayStore,
  formatAgentPublicKey,
  verifyMapaeRequest,
  type MapaeProofSigner,
} from "@agent-mapae/core";
import { AgentKeychain } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createControlPlaneHolderContext,
  createLiveHolderContext,
  createMapaeMcpHandler,
  createSocketHolderContext,
  startStdioMcpServer,
} from "./index.js";

/** Answers JWKS and `POST /v1/verify` requests the way the Control Plane server does. */
function controlPlaneFetch(cp: MapaeControlPlane): typeof globalThis.fetch {
  return async (input, init) => {
    if (String(input).endsWith("/v1/verify")) {
      const body = JSON.parse(String(init?.body)) as { token: string; expectedIssuer?: string };
      return Response.json(await cp.verify(body.token, { expectedIssuer: body.expectedIssuer }));
    }
    return Response.json(cp.getJwks());
  };
}

function signerFor(privateKey: KeyObject): MapaeProofSigner {
  return (context, data) => ({
    signature: signBytes(null, buildAgentSignaturePayload(context, data), privateKey).toString(
      "base64url",
    ),
  });
}

async function callTool(
  handle: ReturnType<typeof createMapaeMcpHandler>,
  name: string,
  args: Record<string, unknown> = {},
): Promise<Record<string, unknown>> {
  const res = await handle({
    jsonrpc: "2.0",
    id: name,
    method: "tools/call",
    params: { name, arguments: args },
  });
  const result = res?.result as { isError?: boolean; content: Array<{ text: string }> };
  return result.isError
    ? { error: result.content[0].text }
    : (JSON.parse(result.content[0].text) as Record<string, unknown>);
}

describe("@agent-mapae/mcp Holder server", () => {
  it("exposes strictly the Holder tools and enforces revocation & secret isolation", async () => {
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
      "mapae_challenge",
      "mapae_present",
      "mapae_verify",
      "mapae_fetch",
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

    // A Mapae without an agent key cannot identify anyone: not shown, and not accepted.
    const presented = await callTool(handle, "mapae_present");
    assert.match(String(presented.error), /no agent key/);
    const verified = await callTool(handle, "mapae_verify", { token: issued.token });
    assert.equal(verified.reason, "key_not_bound");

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
        serverUrl: "https://cp.test",
        fetch: controlPlaneFetch(cp),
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
      assert.equal(presented.isError, true);
      const otp = await call("mapae_get_totp", { service: "github" });
      assert.match(JSON.parse(otp.content[0].text).code, /^\d{6}$/);
      assert.equal(otp.content[0].text.includes(rawSeed), false);
      const verified = await call("mapae_verify", { token: issued.token });
      assert.equal(JSON.parse(verified.content[0].text).reason, "key_not_bound");

      await cp.revoke(issued.record.mapaeId, { actorId: "usr_1" });
      const refused = await call("mapae_get_totp", { service: "github" });
      assert.equal(refused.isError, true);
      assert.match(refused.content[0].text, /revoked/);
    } finally {
      await daemon.close();
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("identifies another agent only from the owner's answer to its own challenge", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issueAgent = async (name: string) => {
      const key = generateKeyPairSync("ed25519");
      const issued = await cp.issue({
        name,
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
        publicKey: formatAgentPublicKey(key.publicKey),
      });
      const holder = createControlPlaneHolderContext({
        controlPlane: cp,
        mapaeId: issued.record.mapaeId,
        getToken: () => issued.token,
        sign: signerFor(key.privateKey),
      });
      return { issued, handle: createMapaeMcpHandler(holder) };
    };
    const alpha = await issueAgent("Alpha");
    const middle = await issueAgent("Middle");
    const checker = await issueAgent("Checker");

    // A key-bound Mapae is not handed out bare.
    const bare = await callTool(alpha.handle, "mapae_present");
    assert.match(String(bare.error), /only in answer to a challenge/);

    // Checker asks, Alpha answers, Checker accepts once.
    const opened = await callTool(checker.handle, "mapae_challenge");
    assert.equal(opened.audience, checker.issued.record.identity.agentId);
    const answer = await callTool(alpha.handle, "mapae_present", {
      audience: opened.audience,
      challenge: opened.challenge,
    });
    const accepted = await callTool(checker.handle, "mapae_verify", {
      token: answer.token,
      proof: answer.proof,
    });
    assert.equal(accepted.valid, true);
    assert.equal((accepted.claims as { name: string }).name, "Alpha");

    // Whoever keeps a copy cannot reuse it: not bare, not with the used proof.
    const copied = await callTool(checker.handle, "mapae_verify", { token: answer.token });
    assert.equal(copied.reason, "proof_required");
    const reused = await callTool(checker.handle, "mapae_verify", {
      token: answer.token,
      proof: answer.proof,
    });
    assert.equal(reused.reason, "unknown_challenge");

    // Middle relays Checker's challenge, but Alpha answers the agent it is talking to.
    const relayed = await callTool(checker.handle, "mapae_challenge");
    const toMiddle = await callTool(alpha.handle, "mapae_present", {
      audience: middle.issued.record.identity.agentId,
      challenge: relayed.challenge,
    });
    const passedOn = await callTool(checker.handle, "mapae_verify", {
      token: toMiddle.token,
      proof: toMiddle.proof,
    });
    assert.equal(passedOn.reason, "proof_mismatch");

    // A revoked Mapae is refused even with a valid answer.
    const late = await callTool(checker.handle, "mapae_challenge");
    const lateAnswer = await callTool(alpha.handle, "mapae_present", {
      audience: late.audience,
      challenge: late.challenge,
    });
    await cp.revoke(alpha.issued.record.mapaeId, { actorId: "usr_1" });
    const revoked = await callTool(checker.handle, "mapae_verify", {
      token: lateAnswer.token,
      proof: lateAnswer.proof,
    });
    assert.equal(revoked.reason, "revoked");
  });

  it("checks revocation when verifying peers from a live holder", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issue = (name: string) =>
      cp.issue({
        name,
        sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
        actorId: "usr_1",
        publicKey: formatAgentPublicKey(generateKeyPairSync("ed25519").publicKey),
      });
    const self = await issue("Self");
    const peer = await issue("Peer");

    const live = createLiveHolderContext({
      token: self.token,
      serverUrl: "https://cp.example.test",
      fetch: controlPlaneFetch(cp),
    });
    // The token checks out; only the missing proof stops it.
    const live1 = await live.verifyPeer(peer.token);
    assert.equal((live1 as { reason?: string }).reason, "proof_required");
    await cp.revoke(peer.record.mapaeId, { actorId: "usr_1" });
    const revoked = await live.verifyPeer(peer.token);
    assert.equal((revoked as { reason?: string }).reason, "revoked");

    // Without a Control Plane there is no way to see a revocation, so peers are not verified.
    const offline = createLiveHolderContext({
      token: self.token,
      jwksUrl: "https://cp.example.test/.well-known/jwks.json",
      fetch: controlPlaneFetch(cp),
    });
    await assert.rejects(() => offline.verifyPeer(peer.token), /MAPAE_SERVER_URL is required/);
  });

  it("does not show a key-bound Mapae from a live holder that has no agent key", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const issued = await cp.issue({
      name: "Bound",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      publicKey: formatAgentPublicKey(generateKeyPairSync("ed25519").publicKey),
    });
    const live = createLiveHolderContext({
      token: issued.token,
      allowedOrigins: ["https://api.example.com"],
    });
    await assert.rejects(
      () => live.present({ audience: "agt_x", challenge: "A".repeat(22) }),
      /No agent key/,
    );
    await assert.rejects(() => live.send({ url: "https://api.example.com/" }), /sign/);
  });

  it("answers challenges and sends proofed requests from the daemon's agent key", async () => {
    const cp = new MapaeControlPlane({ issuer: "https://mapae.test" });
    const agentKey = generateKeyPairSync("ed25519");
    const issued = await cp.issue({
      name: "Daemon",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
      publicKey: formatAgentPublicKey(agentKey.publicKey),
    });
    const checkerIssued = await cp.issue({
      name: "Checker",
      sponsor: { organizationId: "org_1", sponsorId: "usr_1" },
      actorId: "usr_1",
    });
    const checker = createControlPlaneHolderContext({
      controlPlane: cp,
      mapaeId: checkerIssued.record.mapaeId,
      getToken: () => checkerIssued.token,
    });

    const replayStore = createMemoryReplayStore();
    const seen: unknown[] = [];
    const serviceFetch: typeof globalThis.fetch = async (input, init) => {
      const url = new URL(String(input));
      if (url.origin === "https://cp.test") return controlPlaneFetch(cp)(input, init);
      const result = await verifyMapaeRequest(
        {
          method: init?.method ?? "GET",
          url: `${url.pathname}${url.search}`,
          headers: new Headers(init?.headers),
        },
        { jwks: cp.getJwks(), origin: "https://api.example.com", replayStore },
      );
      seen.push(result.valid ? "accepted" : (result as { reason: string }).reason);
      return new Response(result.valid ? "x".repeat(70 * 1024) : "denied", {
        status: result.valid ? 200 : 401,
        headers: { "content-type": "text/plain" },
      });
    };

    const dir = await mkdtemp(join(tmpdir(), "mapae-mcp-bound-"));
    const daemon = await startMapaeAgentDaemon({
      socketPath: join(dir, "agent.sock"),
      token: issued.token,
      agentPrivateKey: agentKey.privateKey,
    });
    try {
      const holder = createSocketHolderContext({
        client: createMapaeSocketClient({ socketPath: daemon.socketPath }),
        serverUrl: "https://cp.test",
        fetch: serviceFetch,
        allowedOrigins: ["https://api.example.com"],
      });

      const opened = await checker.challenge();
      const answer = await holder.present(opened);
      assert.equal(answer.token, issued.token);
      const verified = await checker.verifyPeer(answer.token, { proof: answer.proof ?? undefined });
      assert.equal(verified.valid, true);

      const sent = await holder.send({ url: "https://api.example.com/v1/orders?x=1" });
      assert.equal(sent.status, 200);
      assert.equal(sent.truncated, true);
      assert.equal(Buffer.byteLength(sent.body), 64 * 1024);
      assert.equal(sent.body.includes(issued.token), false);
      await holder.send({ url: "https://api.example.com/v1/orders?x=1" });
      assert.deepEqual(seen, ["accepted", "accepted"]);

      await assert.rejects(() => holder.send({ url: "file:///etc/passwd" }), /http\(s\)/);
      await assert.rejects(
        () => holder.send({ url: "http://169.254.169.254/latest/meta-data/" }),
        /MAPAE_FETCH_ORIGINS/,
      );
      assert.equal(seen.length, 2);
    } finally {
      await daemon.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
