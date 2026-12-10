import { randomBytes, sign as signBytes, type KeyObject } from "node:crypto";
import { chmod, link, lstat, mkdir, unlink } from "node:fs/promises";
import { connect, createServer, type Server, type Socket } from "node:net";
import { basename, dirname, join } from "node:path";
import { decodeBase32, generateTotp, parseOtpAuthUri } from "@agent-mapae/provider-auth";
import { agentPublicKeyOf, parseAgentPrivateKey } from "./keys.js";
import {
  AGENT_SOCKET_OPS,
  DEFAULT_MAX_MESSAGE_BYTES,
  MAX_SIGN_DATA_BYTES,
  buildAgentSignaturePayload,
  decodeSignData,
  isValidSignatureContext,
  type AgentPresentation,
  type AgentPublicKey,
  type AgentSignature,
  type AgentSocketErrorCode,
  type AgentSocketOp,
  type AgentSocketResponse,
  type AgentTotp,
  type AgentWhoami,
} from "./protocol.js";

export interface MapaeAgentDaemonOptions {
  /** Absolute path of the Unix domain socket to listen on. */
  readonly socketPath: string;
  /** Signed Mapae token of the agent this daemon serves. */
  readonly token: string;
  /** TOTP seeds keyed by service name (Base32 secret or `otpauth://totp/...` URI). */
  readonly totpSeeds?: Readonly<Record<string, string>>;
  /** Ed25519 agent private key (KeyObject or PKCS#8 PEM) used by the `sign` op. */
  readonly agentPrivateKey?: KeyObject | string;
  /** Control Plane base URL; when set, gated ops check live status via `POST /v1/verify`. */
  readonly serverUrl?: string;
  readonly fetch?: typeof globalThis.fetch;
  readonly clock?: () => Date;
  /** Timeout for the Control Plane status check; a timeout fails closed (default 5s). */
  readonly serverTimeoutMs?: number;
  readonly maxMessageBytes?: number;
  /** Connections with no traffic at all are closed after this many milliseconds (default 30s). */
  readonly idleTimeoutMs?: number;
  /**
   * A request line must be complete within this many milliseconds of its first byte, so a
   * client cannot hold a connection open by trickling bytes (default 10s).
   */
  readonly requestTimeoutMs?: number;
  /** Concurrent connections beyond this are refused with `too_many_connections` (default 32). */
  readonly maxConnections?: number;
}

export interface MapaeAgentDaemon {
  readonly socketPath: string;
  /** Agent public key in `ed25519:<x>` form, when an agent private key is loaded. */
  readonly publicKey?: string;
  close(): Promise<void>;
}

interface PreparedSeed {
  readonly secret: string;
  readonly digits?: number;
  readonly periodSeconds?: number;
  readonly algorithm?: "sha1" | "sha256";
}

class AgentSocketFailure extends Error {
  constructor(
    readonly code: AgentSocketErrorCode,
    message: string,
  ) {
    super(message);
  }
}

const TOTP_SEED_ENV_PREFIX = "MAPAE_TOTP_SEED_";

/** Normalizes a service name to the `MAPAE_TOTP_SEED_<SERVICE>` suffix form. */
export function normalizeTotpServiceKey(service: string): string {
  return service.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
}

/** Collects `MAPAE_TOTP_SEED_<SERVICE>` entries from an environment into a service → seed map. */
export function loadTotpSeedsFromEnv(
  env: Readonly<Record<string, string | undefined>>,
): Record<string, string> {
  const seeds: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith(TOTP_SEED_ENV_PREFIX) && value) {
      seeds[key.slice(TOTP_SEED_ENV_PREFIX.length)] = value;
    }
  }
  return seeds;
}

function decodeTokenClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new Error("Invalid Mapae token format (expected 3 JWS segments)");
  }
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as unknown;
    if (typeof claims !== "object" || claims === null) throw new Error("not an object");
    return claims as Record<string, unknown>;
  } catch {
    throw new Error("Invalid Mapae token format (payload is not a JSON object)");
  }
}

function prepareSeed(service: string, rawSeed: string): PreparedSeed {
  try {
    const prepared: PreparedSeed = rawSeed.startsWith("otpauth://")
      ? (({ secret, digits, periodSeconds, algorithm }) => ({
          secret,
          digits,
          periodSeconds,
          algorithm,
        }))(parseOtpAuthUri(rawSeed))
      : { secret: rawSeed };
    decodeBase32(prepared.secret);
    generateTotp(prepared.secret, prepared);
    return prepared;
  } catch {
    // Never echo the seed or the parser's message, which may quote seed characters.
    throw new Error(`Invalid TOTP seed configured for service ${service}`);
  }
}

function isoFromSeconds(value: unknown): string | undefined {
  return typeof value === "number" ? new Date(value * 1000).toISOString() : undefined;
}

function errorCode(err: unknown): string | undefined {
  return typeof err === "object" && err !== null && "code" in err
    ? String((err as { code: unknown }).code)
    : undefined;
}

async function isLiveSocket(path: string): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = connect(path);
    probe.once("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.once("error", () => resolve(false));
  });
}

async function prepareSocketPath(socketPath: string): Promise<void> {
  const dir = dirname(socketPath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const dirInfo = await lstat(dir);
  if (!dirInfo.isDirectory()) {
    throw new Error(`Socket directory ${dir} is not a directory`);
  }
  if (typeof process.getuid === "function" && dirInfo.uid !== process.getuid()) {
    throw new Error(`Socket directory ${dir} is not owned by the current user`);
  }
  if ((dirInfo.mode & 0o077) !== 0) {
    throw new Error(
      `Socket directory ${dir} must not be accessible by group or others (chmod 700)`,
    );
  }

  let existing;
  try {
    existing = await lstat(socketPath);
  } catch (err) {
    if (errorCode(err) === "ENOENT") return;
    throw err;
  }
  if (!existing.isSocket()) {
    throw new Error(`Refusing to replace ${socketPath}: it exists and is not a socket`);
  }
  if (await isLiveSocket(socketPath)) {
    throw new Error(`Refusing to start: ${socketPath} is in use by a running daemon`);
  }
  await unlink(socketPath);
}

/**
 * Starts the ssh-agent-style Mapae agent daemon: it holds the agent's token, TOTP seeds, and
 * private key, and answers Holder-scoped requests over a newline-delimited JSON Unix socket.
 * Raw TOTP seeds and the private key are never returned.
 */
export async function startMapaeAgentDaemon(
  options: MapaeAgentDaemonOptions,
): Promise<MapaeAgentDaemon> {
  const { socketPath, token } = options;
  const fetchFn = options.fetch ?? globalThis.fetch;
  const clock = options.clock ?? (() => new Date());
  const maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;
  const idleTimeoutMs = options.idleTimeoutMs ?? 30_000;
  const requestTimeoutMs = options.requestTimeoutMs ?? 10_000;
  const serverTimeoutMs = options.serverTimeoutMs ?? 5_000;
  const maxConnections = options.maxConnections ?? 32;
  // One line plus one socket read (up to 64 KiB) of pipelined input is held per connection.
  const maxBufferedBytes = maxMessageBytes + 64 * 1024;
  const baseServerUrl = options.serverUrl?.replace(/\/+$/, "");

  const claims = decodeTokenClaims(token);
  const seeds = new Map<string, PreparedSeed>();
  const seedSources = new Map<string, string>();
  for (const [service, rawSeed] of Object.entries(options.totpSeeds ?? {})) {
    const key = normalizeTotpServiceKey(service);
    const previous = seedSources.get(key);
    if (previous !== undefined) {
      throw new Error(
        `TOTP seeds for "${previous}" and "${service}" both map to service ${key}; keep only one`,
      );
    }
    seedSources.set(key, service);
    seeds.set(key, prepareSeed(service, rawSeed));
  }
  const privateKey = options.agentPrivateKey
    ? parseAgentPrivateKey(options.agentPrivateKey)
    : undefined;
  const publicKey = privateKey ? agentPublicKeyOf(privateKey) : undefined;

  function isExpired(): boolean {
    return typeof claims.exp === "number" && claims.exp * 1000 <= clock().getTime();
  }

  async function assertUsable(): Promise<void> {
    if (isExpired()) {
      throw new AgentSocketFailure("unusable", "Mapae token is expired");
    }
    if (!baseServerUrl) return;
    let result: unknown;
    try {
      const res = await fetchFn(`${baseServerUrl}/v1/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(serverTimeoutMs),
      });
      if (!res.ok) {
        throw new AgentSocketFailure(
          "unusable",
          `Control Plane status check failed (HTTP ${res.status})`,
        );
      }
      result = await res.json();
    } catch (err) {
      if (err instanceof AgentSocketFailure) throw err;
      throw new AgentSocketFailure("unusable", "Control Plane status check failed");
    }
    // Only an explicit boolean `valid: true` counts as usable; anything else fails closed.
    const verdict = (typeof result === "object" && result !== null ? result : {}) as {
      valid?: unknown;
      reason?: unknown;
    };
    if (verdict.valid !== true) {
      const reason = typeof verdict.reason === "string" ? verdict.reason : "invalid_response";
      throw new AgentSocketFailure("unusable", `Mapae is not usable (reason=${reason})`);
    }
  }

  function requireKey(): KeyObject {
    if (!privateKey) {
      throw new AgentSocketFailure("not_configured", "No agent private key is loaded");
    }
    return privateKey;
  }

  const handlers: Record<AgentSocketOp, (req: Record<string, unknown>) => Promise<unknown>> = {
    async whoami(): Promise<AgentWhoami> {
      const expired = isExpired();
      return {
        mapaeId: claims.jti,
        version: claims.ver,
        agentId: claims.sub,
        name: claims.name,
        issuer: claims.iss,
        sponsor: claims.sponsorSnapshot,
        status: expired ? "expired" : "active",
        usable: !expired,
        issuedAt: isoFromSeconds(claims.iat),
        expiresAt: isoFromSeconds(claims.exp),
        capabilities: claims.capabilitiesSnapshot,
        publicKey,
      };
    },

    async present(): Promise<AgentPresentation> {
      await assertUsable();
      return {
        token,
        mapaeId: String(claims.jti ?? ""),
        version: Number(claims.ver ?? 1),
        expiresAt: isoFromSeconds(claims.exp),
      };
    },

    async totp(req): Promise<AgentTotp> {
      const service = req.service;
      if (typeof service !== "string" || service.length === 0 || service.length > 64) {
        throw new AgentSocketFailure("bad_request", "totp requires a service name (1-64 chars)");
      }
      await assertUsable();
      const seed = seeds.get(normalizeTotpServiceKey(service));
      if (!seed) {
        throw new AgentSocketFailure("not_found", `No TOTP seed configured for ${service}`);
      }
      const otp = generateTotp(seed.secret, { ...seed, timestampMs: clock().getTime() });
      return { service, code: otp.code, expiresInSeconds: otp.expiresInSeconds };
    },

    async sign(req): Promise<AgentSignature> {
      const key = requireKey();
      const { context, data } = req;
      if (typeof context !== "string" || !isValidSignatureContext(context)) {
        throw new AgentSocketFailure(
          "bad_request",
          "sign requires a context matching /^[a-z0-9][a-z0-9._:-]{0,63}$/",
        );
      }
      if (typeof data !== "string") {
        throw new AgentSocketFailure("bad_request", "sign requires base64url data");
      }
      let bytes: Buffer;
      try {
        bytes = decodeSignData(data);
      } catch {
        throw new AgentSocketFailure("bad_request", "sign requires base64url data");
      }
      if (bytes.length > MAX_SIGN_DATA_BYTES) {
        throw new AgentSocketFailure(
          "bad_request",
          `sign data must be at most ${MAX_SIGN_DATA_BYTES} bytes`,
        );
      }
      await assertUsable();
      const signature = signBytes(null, buildAgentSignaturePayload(context, bytes), key);
      return {
        alg: "EdDSA",
        context,
        publicKey: publicKey as string,
        signature: signature.toString("base64url"),
      };
    },

    async public_key(): Promise<AgentPublicKey> {
      requireKey();
      return { alg: "EdDSA", publicKey: publicKey as string };
    },
  };

  async function handleLine(line: Buffer): Promise<AgentSocketResponse> {
    let req: unknown;
    try {
      req = JSON.parse(line.toString("utf8"));
    } catch {
      return { id: null, ok: false, error: { code: "bad_request", message: "Malformed JSON" } };
    }
    if (typeof req !== "object" || req === null || Array.isArray(req)) {
      return {
        id: null,
        ok: false,
        error: { code: "bad_request", message: "Request must be a JSON object" },
      };
    }
    const body = req as Record<string, unknown>;
    const id = typeof body.id === "string" || typeof body.id === "number" ? body.id : null;
    const op = body.op;
    if (typeof op !== "string" || !(AGENT_SOCKET_OPS as readonly string[]).includes(op)) {
      return {
        id,
        ok: false,
        error: {
          code: "unknown_op",
          message: `Unknown op; supported ops: ${AGENT_SOCKET_OPS.join(", ")}`,
        },
      };
    }
    try {
      const result = await handlers[op as AgentSocketOp](body);
      return { id, ok: true, result };
    } catch (err) {
      if (err instanceof AgentSocketFailure) {
        return { id, ok: false, error: { code: err.code, message: err.message } };
      }
      return { id, ok: false, error: { code: "internal", message: "Internal error" } };
    }
  }

  /**
   * Serves one connection with backpressure: one request at a time, the socket paused while a
   * request is in flight and until a blocked write drains, and a bounded input buffer.
   */
  function handleConnection(socket: Socket): void {
    let buffered: Buffer = Buffer.alloc(0);
    let busy = false;
    let peerEnded = false;
    let lineDeadline: NodeJS.Timeout | undefined;

    const clearLineDeadline = () => {
      if (lineDeadline) clearTimeout(lineDeadline);
      lineDeadline = undefined;
    };
    const writeAndWait = (res: AgentSocketResponse) =>
      new Promise<void>((resolve) => {
        if (socket.destroyed || !socket.writable) return resolve();
        if (socket.write(`${JSON.stringify(res)}\n`)) return resolve();
        const done = () => {
          socket.off("drain", done);
          socket.off("close", done);
          resolve();
        };
        socket.once("drain", done);
        socket.once("close", done);
      });
    const rejectOversized = () => {
      clearLineDeadline();
      buffered = Buffer.alloc(0);
      socket.pause();
      const res: AgentSocketResponse = {
        id: null,
        ok: false,
        error: { code: "message_too_large", message: `Request exceeds ${maxMessageBytes} bytes` },
      };
      // Destroy once the error is flushed (or right away if the peer is not reading).
      socket.write(`${JSON.stringify(res)}\n`, () => socket.destroy());
      setTimeout(() => socket.destroy(), 1_000).unref();
    };

    const pump = async () => {
      if (busy || socket.destroyed) return;
      busy = true;
      socket.pause();
      try {
        let newline: number;
        while (!socket.destroyed && (newline = buffered.indexOf(0x0a)) !== -1) {
          const line = buffered.subarray(0, newline);
          buffered = buffered.subarray(newline + 1);
          clearLineDeadline();
          if (line.length > maxMessageBytes) {
            rejectOversized();
            return;
          }
          if (line.toString("utf8").trim().length === 0) continue;
          await writeAndWait(await handleLine(line));
        }
      } finally {
        busy = false;
      }
      if (socket.destroyed) return;
      if (peerEnded) {
        // The client half-closed: every complete line has been answered, so finish our side.
        clearLineDeadline();
        socket.end();
        return;
      }
      if (buffered.length > maxMessageBytes) {
        rejectOversized();
        return;
      }
      if (buffered.length > 0 && !lineDeadline) {
        lineDeadline = setTimeout(() => socket.destroy(), requestTimeoutMs);
      }
      socket.resume();
    };

    socket.setTimeout(idleTimeoutMs, () => socket.destroy());
    socket.on("error", () => socket.destroy());
    socket.on("close", clearLineDeadline);
    socket.on("end", () => {
      peerEnded = true;
      void pump();
    });
    socket.on("data", (chunk: Buffer) => {
      buffered = buffered.length === 0 ? chunk : Buffer.concat([buffered, chunk]);
      if (buffered.length > maxBufferedBytes) {
        rejectOversized();
        return;
      }
      void pump();
    });
  }

  await prepareSocketPath(socketPath);

  const connections = new Set<Socket>();
  // allowHalfOpen keeps our write side open after the client half-closes (`printf ... | nc -U`),
  // so a request still waiting on the Control Plane gets its response before we end.
  const server: Server = createServer({ allowHalfOpen: true }, (socket) => {
    if (connections.size >= maxConnections) {
      const res: AgentSocketResponse = {
        id: null,
        ok: false,
        error: { code: "too_many_connections", message: "Too many concurrent connections" },
      };
      socket.on("error", () => socket.destroy());
      socket.end(`${JSON.stringify(res)}\n`, () => socket.destroy());
      setTimeout(() => socket.destroy(), 1_000).unref();
      return;
    }
    connections.add(socket);
    socket.on("close", () => connections.delete(socket));
    handleConnection(socket);
  });

  // Bind to a temporary name, chmod it, then hard-link it into place. Node unlinks the bound
  // name on close, so binding the final path directly would let close() remove another
  // daemon's socket there; link() also refuses to replace a file that appeared meanwhile.
  // The temporary name is never longer than the final name (socket paths are limited to about
  // 104 bytes), so any path that fits as the final socket also fits while binding.
  const hexChars = Math.max(1, Math.min(8, basename(socketPath).length - 1));
  let bindPath = "";
  for (let attempt = 0; ; attempt += 1) {
    bindPath = join(dirname(socketPath), `.${randomBytes(4).toString("hex").slice(0, hexChars)}`);
    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(bindPath, () => {
          server.off("error", reject);
          resolve();
        });
      });
      break;
    } catch (err) {
      if (errorCode(err) === "EADDRINUSE" && attempt < 8) continue;
      if (errorCode(err) === "EINVAL" || errorCode(err) === "ENAMETOOLONG") {
        throw new Error(`Socket path ${socketPath} is too long for a Unix socket`, { cause: err });
      }
      throw err;
    }
  }
  let dev: number;
  let ino: number;
  try {
    // The 0700 parent directory already blocks other users; 0600 is defense in depth.
    await chmod(bindPath, 0o600);
    // Remember which file is ours (read before linking, so no other file can be recorded) so
    // close() never unlinks another daemon's socket at this path.
    ({ dev, ino } = await lstat(bindPath));
    await link(bindPath, socketPath);
  } catch (err) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (errorCode(err) === "EEXIST") {
      throw new Error(`Refusing to start: ${socketPath} appeared while starting`, { cause: err });
    }
    throw err;
  } finally {
    await unlink(bindPath).catch(() => undefined);
  }

  let closing: Promise<void> | undefined;
  return {
    socketPath,
    publicKey,
    close() {
      closing ??= (async () => {
        for (const socket of connections) socket.destroy();
        await new Promise<void>((resolve) => server.close(() => resolve()));
        try {
          const current = await lstat(socketPath);
          if (current.dev === dev && current.ino === ino) await unlink(socketPath);
        } catch (err) {
          if (errorCode(err) !== "ENOENT") throw err;
        }
      })();
      return closing;
    },
  };
}
