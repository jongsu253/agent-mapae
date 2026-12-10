import { afterEach, beforeEach, describe, it } from "vitest";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { chmod, mkdir, mkdtemp, rm, stat, unlink, writeFile } from "node:fs/promises";
import { connect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import {
  MapaeControlPlane,
  createMapaeFetch,
  createMemoryReplayStore,
  verifyMapaeRequest,
} from "@agent-mapae/core";
import { generateTotp } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  AGENT_SIGNATURE_PREFIX,
  buildAgentSignaturePayload,
  createMapaeSocketClient,
  formatAgentPublicKey,
  generateAgentKeyFile,
  loadAgentPrivateKeyFile,
  loadAgentSecretsFile,
  loadTotpSeedsFromEnv,
  MapaeSocketError,
  startMapaeAgentDaemon,
  verifyAgentSignature,
  type MapaeAgentDaemon,
  type MapaeAgentDaemonOptions,
} from "./index.js";

const execFileAsync = promisify(execFile);

const GITHUB_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SLACK_SEED = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const SLACK_URI = `otpauth://totp/Acme:zero?secret=${SLACK_SEED}&digits=8&period=60&algorithm=SHA256`;
const FIXED_NOW = new Date("2026-01-01T00:00:00Z");

interface Fixture {
  readonly dir: string;
  readonly socketPath: string;
  readonly cp: MapaeControlPlane;
  readonly token: string;
  readonly mapaeId: string;
  readonly privateKey: KeyObject;
  readonly publicKey: string;
}

async function issueFixture(dir: string): Promise<Fixture> {
  const cp = new MapaeControlPlane({
    issuer: "https://mapae.test",
    providers: createMockProviderRegistry(),
    clock: () => FIXED_NOW,
  });
  const { privateKey, publicKey: pub } = generateKeyPairSync("ed25519");
  const publicKey = formatAgentPublicKey(pub);
  const issued = await cp.issue({
    name: "Zero",
    sponsor: { organizationId: "org_1", sponsorId: "usr_1", domain: "acme.example" },
    actorId: "usr_1",
    capabilities: ["email"],
    publicKey,
  });
  return {
    dir,
    socketPath: join(dir, "run", "agent.sock"),
    cp,
    token: issued.token,
    mapaeId: issued.record.mapaeId,
    privateKey,
    publicKey,
  };
}

/** Sends raw bytes on one connection and collects newline-framed responses until it closes. */
function rawExchange(
  socketPath: string,
  payload: string | Buffer,
  expectedLines: number,
): Promise<{ lines: Array<Record<string, unknown>>; closed: boolean }> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath);
    let buffered = "";
    let closed = false;
    const lines: Array<Record<string, unknown>> = [];
    const done = () => {
      socket.destroy();
      resolve({ lines, closed });
    };
    socket.on("connect", () => socket.write(payload));
    socket.on("error", reject);
    socket.on("data", (chunk) => {
      buffered += chunk.toString("utf8");
      let idx: number;
      while ((idx = buffered.indexOf("\n")) !== -1) {
        lines.push(JSON.parse(buffered.slice(0, idx)) as Record<string, unknown>);
        buffered = buffered.slice(idx + 1);
      }
      if (lines.length >= expectedLines && !closed) {
        setTimeout(done, 20);
      }
    });
    socket.on("end", () => {
      closed = true;
      done();
    });
  });
}

describe("@agent-mapae/agent-socket daemon", () => {
  let dir: string;
  let fx: Fixture;
  const daemons: MapaeAgentDaemon[] = [];
  const responses: string[] = [];

  async function start(overrides: Partial<MapaeAgentDaemonOptions> = {}) {
    const daemon = await startMapaeAgentDaemon({
      socketPath: fx.socketPath,
      token: fx.token,
      totpSeeds: { github: GITHUB_SEED, slack: SLACK_URI },
      agentPrivateKey: fx.privateKey,
      clock: () => FIXED_NOW,
      ...overrides,
    });
    daemons.push(daemon);
    return daemon;
  }

  async function record<T>(p: Promise<T>): Promise<T> {
    try {
      const v = await p;
      responses.push(JSON.stringify(v));
      return v;
    } catch (err) {
      responses.push(err instanceof Error ? err.message : String(err));
      throw err;
    }
  }

  function client() {
    const c = createMapaeSocketClient({ socketPath: fx.socketPath });
    return {
      whoami: () => record(c.whoami()),
      present: () => record(c.present()),
      totp: (s: string) => record(c.totp(s)),
      sign: (ctx: string, data: Uint8Array | string) => record(c.sign(ctx, data)),
      publicKey: () => record(c.publicKey()),
    };
  }

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "mapae-sock-"));
    fx = await issueFixture(dir);
  });

  afterEach(async () => {
    await Promise.all(daemons.splice(0).map((d) => d.close()));
    await rm(dir, { recursive: true, force: true });
  });

  it("serves whoami, present, totp, sign, and public_key over the socket", async () => {
    await start();
    const c = client();

    const whoami = await c.whoami();
    assert.equal(whoami.mapaeId, fx.mapaeId);
    assert.equal(whoami.name, "Zero");
    assert.equal(whoami.status, "active");
    assert.equal(whoami.usable, true);
    assert.equal(whoami.publicKey, fx.publicKey);

    const presented = await c.present();
    assert.equal(presented.token, fx.token);
    assert.equal(presented.mapaeId, fx.mapaeId);
    assert.equal(presented.version, 1);
    const verified = await fx.cp.verify(presented.token);
    assert.equal(verified.valid, true);

    const github = await c.totp("github");
    assert.equal(github.code, generateTotp(GITHUB_SEED, { timestampMs: FIXED_NOW.getTime() }).code);
    const slack = await c.totp("slack");
    assert.equal(slack.code.length, 8);
    assert.equal(
      slack.code,
      generateTotp(SLACK_SEED, {
        timestampMs: FIXED_NOW.getTime(),
        digits: 8,
        periodSeconds: 60,
        algorithm: "sha256",
      }).code,
    );
    await assert.rejects(c.totp("gitlab"), (err: unknown) => {
      assert.ok(err instanceof MapaeSocketError);
      assert.equal(err.code, "not_found");
      return true;
    });

    const pk = await c.publicKey();
    assert.deepEqual(pk, { alg: "EdDSA", publicKey: fx.publicKey });

    const challenge = Buffer.from("nonce-123", "utf8");
    const sig = await c.sign("a2a-handshake", challenge);
    assert.equal(sig.publicKey, fx.publicKey);
    assert.equal(
      verifyAgentSignature({
        publicKey: fx.publicKey,
        context: "a2a-handshake",
        data: challenge,
        signature: sig.signature,
      }),
      true,
    );
    // Domain separation: the same signature does not verify under another context or raw data.
    assert.equal(
      verifyAgentSignature({
        publicKey: fx.publicKey,
        context: "other",
        data: challenge,
        signature: sig.signature,
      }),
      false,
    );
    assert.ok(buildAgentSignaturePayload("a2a-handshake", challenge).includes(0));
  });

  it("signs per-request Mapae proofs through createMapaeFetch that verifyMapaeRequest accepts once", async () => {
    await start();
    const c = client();
    let seen: Headers | undefined;
    const mapaeFetch = createMapaeFetch({
      getToken: async () => (await c.present()).token,
      sign: c.sign,
      clock: () => FIXED_NOW,
      fetch: async (_input, init) => {
        seen = new Headers(init?.headers);
        return new Response("ok");
      },
    });
    await mapaeFetch("https://peer.example.com/v1/tasks", { method: "POST", body: "{}" });
    const request = { method: "POST", url: "/v1/tasks", headers: seen! };
    const options = {
      jwks: fx.cp.getJwks(),
      origin: "https://peer.example.com",
      replayStore: createMemoryReplayStore({ now: () => FIXED_NOW.getTime() }),
      now: FIXED_NOW,
    };
    assert.equal((await verifyMapaeRequest(request, options)).valid, true);
    const replay = await verifyMapaeRequest(request, options);
    assert.equal(replay.valid ? "valid" : replay.reason, "proof_replayed");
  });

  it("cannot be used to sign a JWS signing input such as a Mapae token", async () => {
    await start();
    const c = client();
    const [header, payload, signature] = fx.token.split(".");
    const sig = await c.sign("jws", `${header}.${payload}`);
    assert.notEqual(sig.signature, signature);
    const payloadBytes = buildAgentSignaturePayload("jws", Buffer.from(`${header}.${payload}`));
    assert.ok(payloadBytes.toString("utf8").startsWith(AGENT_SIGNATURE_PREFIX));
    assert.equal(payloadBytes.toString("utf8").startsWith("eyJ"), false);
    // Contexts that could smuggle a JWS-like prefix are rejected.
    await assert.rejects(c.sign("eyJ.abc", "x"), /context/);
    await assert.rejects(c.sign("", "x"), /context/);
  });

  it("creates the socket with owner-only permissions and unlinks it on close", async () => {
    const daemon = await start();
    const dirMode = (await stat(join(fx.dir, "run"))).mode & 0o777;
    const sockInfo = await stat(fx.socketPath);
    assert.equal(dirMode, 0o700);
    assert.ok(sockInfo.isSocket());
    assert.equal(sockInfo.mode & 0o777, 0o600);

    await daemon.close();
    await assert.rejects(stat(fx.socketPath), { code: "ENOENT" });
  });

  it("refuses a live socket, replaces a stale one, and never replaces other files", async () => {
    await start();
    await assert.rejects(start(), /in use by a running daemon/);
    await daemons.splice(0)[0].close();

    // A process killed with SIGKILL leaves a stale socket file behind.
    await execFileAsync(process.execPath, [
      "-e",
      `require("node:net").createServer().listen(${JSON.stringify(fx.socketPath)}, () => process.kill(process.pid, "SIGKILL"))`,
    ]).catch(() => undefined);
    assert.ok((await stat(fx.socketPath)).isSocket());
    await start();
    assert.equal((await client().whoami()).mapaeId, fx.mapaeId);
    await daemons.splice(0)[0].close();

    await writeFile(fx.socketPath, "not a socket");
    await assert.rejects(start(), /exists and is not a socket/);
  });

  it("refuses a socket directory accessible by group or others", async () => {
    const shared = join(fx.dir, "shared");
    await mkdir(shared, { mode: 0o755 });
    await chmod(shared, 0o755);
    await assert.rejects(
      start({ socketPath: join(shared, "agent.sock") }),
      /must not be accessible by group or others/,
    );
  });

  it("rejects malformed, unknown, and oversized requests without affecting other requests", async () => {
    await start({ maxMessageBytes: 1024 });

    const mixed = await rawExchange(
      fx.socketPath,
      '{not json\n[1,2]\n{"id":7,"op":"export_seed"}\n{"id":8}\n{"id":9,"op":"whoami"}\n',
      5,
    );
    assert.deepEqual(
      mixed.lines.map((l) => [l.id, l.ok, (l.error as { code?: string } | undefined)?.code]),
      [
        [null, false, "bad_request"],
        [null, false, "bad_request"],
        [7, false, "unknown_op"],
        [8, false, "unknown_op"],
        [9, true, undefined],
      ],
    );

    const oversized = await rawExchange(
      fx.socketPath,
      `{"op":"whoami","pad":"${"a".repeat(4096)}`,
      1,
    );
    assert.equal(oversized.lines[0].ok, false);
    assert.equal((oversized.lines[0].error as { code: string }).code, "message_too_large");
    assert.equal(oversized.closed, true);

    const badSign = await rawExchange(
      fx.socketPath,
      '{"id":1,"op":"sign","context":"ok","data":"!!"}\n{"id":2,"op":"totp"}\n',
      2,
    );
    assert.deepEqual(
      badSign.lines.map((l) => (l.error as { code: string }).code),
      ["bad_request", "bad_request"],
    );

    // The daemon keeps serving new connections.
    assert.equal((await client().whoami()).usable, true);
  });

  it("refuses totp, sign, and present once the token has expired", async () => {
    const later = new Date(FIXED_NOW.getTime() + 2 * 86400 * 1000);
    await start({ clock: () => later });
    const c = client();
    const whoami = await c.whoami();
    assert.equal(whoami.status, "expired");
    assert.equal(whoami.usable, false);
    for (const call of [() => c.present(), () => c.totp("github"), () => c.sign("ctx", "x")]) {
      await assert.rejects(call(), (err: unknown) => {
        assert.ok(err instanceof MapaeSocketError);
        assert.equal(err.code, "unusable");
        assert.match(err.message, /expired/);
        return true;
      });
    }
  });

  it("refuses totp, sign, and present once the Control Plane reports revocation, and fails closed", async () => {
    let reachable = true;
    const fakeFetch: typeof globalThis.fetch = async (input, init) => {
      if (!reachable) throw new Error("connect ECONNREFUSED");
      assert.equal(String(input), "https://cp.test/v1/verify");
      const body = JSON.parse(String(init?.body)) as { token: string };
      return Response.json(await fx.cp.verify(body.token));
    };
    await start({ serverUrl: "https://cp.test/", fetch: fakeFetch });
    const c = client();
    assert.equal((await c.present()).token, fx.token);

    await fx.cp.revoke(fx.mapaeId, { actorId: "usr_1", reason: "compromised" });
    for (const call of [() => c.present(), () => c.totp("github"), () => c.sign("ctx", "x")]) {
      await assert.rejects(call(), /not usable \(reason=revoked\)/);
    }

    reachable = false;
    await assert.rejects(c.totp("github"), /Control Plane status check failed/);
  });

  it("never returns seeds or private key material in any response", async () => {
    await start();
    const c = client();
    await c.whoami();
    await c.present();
    await c.totp("github");
    await c.totp("slack");
    await c.sign("ctx", "hello");
    await c.publicKey();
    await c.totp("missing").catch(() => undefined);
    const raw = await rawExchange(
      fx.socketPath,
      '{"op":"seed","service":"github"}\n{"op":"private_key"}\n{"op":"totp","service":"github","export":true}\n',
      3,
    );
    responses.push(...raw.lines.map((l) => JSON.stringify(l)));

    const jwk = fx.privateKey.export({ format: "jwk" }) as { d: string };
    const pem = fx.privateKey.export({ format: "pem", type: "pkcs8" }) as string;
    const pemBody = pem.split("\n").slice(1, -2).join("");
    const forbidden = [GITHUB_SEED, SLACK_SEED, SLACK_URI, jwk.d, pemBody, "PRIVATE KEY"];
    assert.ok(responses.length >= 10);
    for (const response of responses) {
      for (const secret of forbidden) {
        assert.equal(response.includes(secret), false, `response leaked secret material`);
      }
    }
  });

  it("validates configuration at startup without echoing secrets", async () => {
    await assert.rejects(start({ token: "not-a-token" }), /Invalid Mapae token format/);
    const badSeed = "SECRETSEED0189";
    await assert.rejects(start({ totpSeeds: { github: badSeed } }), (err: unknown) => {
      assert.ok(err instanceof Error);
      assert.match(err.message, /Invalid TOTP seed configured for service github/);
      assert.equal(err.message.includes(badSeed), false);
      assert.equal(err.message.includes("0"), false);
      return true;
    });
    const { privateKey } = generateKeyPairSync("x25519");
    await assert.rejects(start({ agentPrivateKey: privateKey }), /Ed25519/);
  });

  it("reports not_configured for sign and public_key without an agent key", async () => {
    await start({ agentPrivateKey: undefined });
    const c = client();
    assert.equal((await c.whoami()).publicKey, undefined);
    await assert.rejects(c.publicKey(), /No agent private key/);
    await assert.rejects(c.sign("ctx", "x"), /No agent private key/);
  });

  it("reports a transport error when no daemon is listening", async () => {
    await assert.rejects(
      createMapaeSocketClient({ socketPath: fx.socketPath }).whoami(),
      (err: unknown) => err instanceof MapaeSocketError && err.code === "transport",
    );
  });

  it("applies backpressure to a client that keeps sending but never reads", async () => {
    let verifyCalls = 0;
    await start({
      serverUrl: "https://cp.test",
      fetch: async () => {
        verifyCalls += 1;
        return Response.json({ valid: true });
      },
    });
    global.gc?.();
    const heapBefore = process.memoryUsage().heapUsed;

    const flooder: Socket = connect(fx.socketPath);
    await new Promise<void>((resolve) => flooder.once("connect", () => resolve()));
    flooder.pause(); // never read responses
    const line = Buffer.from('{"op":"present"}\n'.repeat(1024));
    let blocked = false;
    const deadline = Date.now() + 1_500;
    while (Date.now() < deadline) {
      if (!flooder.write(line)) {
        const drained = await Promise.race([
          new Promise<boolean>((resolve) => flooder.once("drain", () => resolve(true))),
          new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 300)),
        ]);
        if (!drained) {
          blocked = true;
          break;
        }
      }
    }
    assert.equal(blocked, true, "the daemon must stop reading from a client that does not read");

    // The daemon stays up, answers other clients, and did bounded work for the flooder.
    const callsWhileBlocked = verifyCalls;
    await new Promise((resolve) => setTimeout(resolve, 200));
    assert.equal(verifyCalls, callsWhileBlocked + 0, "no more Control Plane calls while blocked");
    assert.equal((await client().whoami()).usable, true);
    assert.ok(callsWhileBlocked < 5_000, `verify calls stayed bounded (${callsWhileBlocked})`);
    const heapGrowth = process.memoryUsage().heapUsed - heapBefore;
    assert.ok(heapGrowth < 64 * 1024 * 1024, `heap growth stayed bounded (${heapGrowth} bytes)`);
    flooder.destroy();
  });

  it("refuses connections beyond maxConnections cleanly", async () => {
    await start({ maxConnections: 2 });
    const held = [connect(fx.socketPath), connect(fx.socketPath)];
    await Promise.all(held.map((s) => new Promise((resolve) => s.once("connect", resolve))));
    const refused = await rawExchange(fx.socketPath, "", 1);
    assert.equal((refused.lines[0].error as { code: string }).code, "too_many_connections");
    held.forEach((s) => s.destroy());
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal((await client().whoami()).usable, true);
  });

  it("closes a connection whose request line is trickled past the request deadline", async () => {
    await start({ requestTimeoutMs: 150, idleTimeoutMs: 10_000 });
    const socket = connect(fx.socketPath);
    const closedAt = new Promise<number>((resolve) =>
      socket.once("close", () => resolve(Date.now())),
    );
    socket.on("error", () => undefined);
    const startedAt = Date.now();
    const trickle = setInterval(() => socket.writable && socket.write("{"), 30);
    const closed = await closedAt;
    clearInterval(trickle);
    assert.ok(closed - startedAt < 1_000, "trickled bytes must not extend the deadline");
  });

  it("only unlinks its own socket on close", async () => {
    const a = await start();
    await unlink(fx.socketPath);
    await start();
    await a.close();
    assert.ok((await stat(fx.socketPath)).isSocket());
    assert.equal((await client().whoami()).mapaeId, fx.mapaeId);
  });

  it("fails closed unless the Control Plane answers valid: true, and on timeout", async () => {
    let body: unknown = { valid: "false", reason: "revoked" };
    let hang = false;
    const fakeFetch: typeof globalThis.fetch = (_input, init) => {
      if (!hang) return Promise.resolve(Response.json(body));
      return new Promise((_resolve, reject) =>
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason)),
      );
    };
    await start({ serverUrl: "https://cp.test", fetch: fakeFetch, serverTimeoutMs: 50 });
    const c = client();
    await assert.rejects(c.present(), /not usable \(reason=revoked\)/);
    body = { valid: 1 };
    await assert.rejects(c.present(), /reason=invalid_response/);
    body = "ok";
    await assert.rejects(c.present(), /not usable/);
    body = { valid: true };
    assert.equal((await c.present()).token, fx.token);
    hang = true;
    await assert.rejects(c.totp("github"), /Control Plane status check failed/);
  });

  it("answers a client that half-closes while its request waits on the Control Plane", async () => {
    await start({
      serverUrl: "https://cp.test",
      fetch: async () => {
        await new Promise((resolve) => setTimeout(resolve, 150));
        return Response.json({ valid: true });
      },
    });
    const res = await new Promise<{ lines: string[]; ended: boolean }>((resolve, reject) => {
      const socket = connect(fx.socketPath);
      let text = "";
      socket.on("connect", () => socket.end('{"id":1,"op":"present"}\n'));
      socket.on("data", (chunk) => (text += chunk.toString("utf8")));
      socket.on("error", reject);
      socket.on("end", () => resolve({ lines: text.trim().split("\n"), ended: true }));
    });
    assert.equal(res.ended, true);
    assert.equal(res.lines.length, 1);
    assert.equal((JSON.parse(res.lines[0]) as { ok: boolean }).ok, true);
  });

  it("accepts long socket paths that fit the platform limit", async () => {
    const limit = process.platform === "darwin" ? 103 : 107;
    const finalName = "a.sock";
    let deep = fx.dir;
    while (deep.length + 1 + finalName.length < limit - 12) deep = join(deep, "d");
    const pad = limit - (deep.length + 1 + finalName.length) - 2;
    if (pad > 0) deep = join(deep, "x".repeat(pad));
    const socketPath = join(deep, finalName);
    assert.ok(Buffer.byteLength(socketPath) <= limit);
    const daemon = await start({ socketPath });
    const c = createMapaeSocketClient({ socketPath: daemon.socketPath });
    assert.equal((await c.whoami()).mapaeId, fx.mapaeId);
    await assert.rejects(
      start({ socketPath: join(deep, "b".repeat(40)) }),
      /is too long for a Unix socket/,
    );
  });

  it("serves a pipelined burst of small requests even with a small line limit", async () => {
    await start({ maxMessageBytes: 1024 });
    const burst = '{"op":"whoami","id":1}\n'.repeat(200);
    const res = await rawExchange(fx.socketPath, burst, 200);
    assert.equal(res.lines.length, 200);
    assert.ok(res.lines.every((l) => l.ok === true));
  });

  it("refuses TOTP seed names that collide after normalization", async () => {
    await assert.rejects(
      start({ totpSeeds: { github: GITHUB_SEED, GITHUB: SLACK_SEED } }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /"github" and "GITHUB" both map to service GITHUB/);
        assert.equal(err.message.includes(GITHUB_SEED), false);
        return true;
      },
    );
  });
});

describe("@agent-mapae/agent-socket keys and env helpers", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "mapae-key-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes an owner-only key file, refuses to overwrite it, and loads it back", async () => {
    const path = join(dir, "agent.key");
    const { publicKey } = await generateAgentKeyFile(path);
    assert.match(publicKey, /^ed25519:[A-Za-z0-9_-]{43}$/);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    await assert.rejects(generateAgentKeyFile(path), { code: "EEXIST" });

    const loaded = await loadAgentPrivateKeyFile(path);
    assert.equal(formatAgentPublicKey(createPublicKey(loaded)), publicKey);

    await chmod(path, 0o644);
    await assert.rejects(loadAgentPrivateKeyFile(path), /chmod 600/);
  });

  it("reads a private dotenv secrets file and refuses unprotected or non-regular ones", async () => {
    const path = join(dir, "agent.env");
    await writeFile(
      path,
      `MAPAE_TOKEN=a.b.c\nMAPAE_TOTP_SEED_GITHUB="${GITHUB_SEED}"\n# comment\n`,
      { mode: 0o600 },
    );
    assert.deepEqual(await loadAgentSecretsFile(path), {
      MAPAE_TOKEN: "a.b.c",
      MAPAE_TOTP_SEED_GITHUB: GITHUB_SEED,
    });
    await chmod(path, 0o640);
    await assert.rejects(loadAgentSecretsFile(path), /chmod 600/);
    await assert.rejects(loadAgentSecretsFile(dir), /must be a regular file/);
  });

  it("collects MAPAE_TOTP_SEED_<SERVICE> entries", () => {
    assert.deepEqual(
      loadTotpSeedsFromEnv({
        MAPAE_TOTP_SEED_GITHUB: GITHUB_SEED,
        MAPAE_TOTP_SEED_EMPTY: "",
        MAPAE_TOKEN: "x",
      }),
      { GITHUB: GITHUB_SEED },
    );
  });
});
