import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import {
  createMapaeFetch,
  createMapaePeerProof,
  createMapaePeerVerifier,
  isMapaeUsable,
  summarizeCapabilities,
  verifyMapaeToken,
  type CapabilityBinding,
  type CapabilityKind,
  type JwksDocument,
  type MapaeControlPlane,
  type MapaePeerChallenge,
  type MapaePeerProofClaims,
  type MapaePeerProofFailureReason,
  type MapaePeerVerifier,
  type MapaeProofSigner,
  type MapaeTokenClaims,
  type VerifyMapaeResult,
} from "@agent-mapae/core";
import type { MapaeSocketClient } from "@agent-mapae/agent-socket";
import { generateTotp, parseOtpAuthUri, type AgentKeychain } from "@agent-mapae/provider-auth";

/** Upper bound for a response body returned by `send`, in bytes. */
export const MAX_SEND_RESPONSE_BYTES = 64 * 1024;

/** Timeout for JWKS and status checks while verifying another agent, in milliseconds. */
export const PEER_CHECK_TIMEOUT_MS = 5_000;

/** Timeout for one request sent with `send`, in milliseconds. */
export const SEND_TIMEOUT_MS = 30_000;

/** Parses a comma-separated origin list (such as `MAPAE_FETCH_ORIGINS`) into origins. */
export function parseAllowedOrigins(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => {
      const parsed = new URL(entry);
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        throw new Error(`Allowed origin must be http(s): ${entry}`);
      }
      return parsed.origin;
    });
}

export interface HolderWhoami {
  readonly mapaeId: unknown;
  readonly version: unknown;
  readonly agentId: unknown;
  readonly name: unknown;
  readonly sponsor: unknown;
  readonly status: string;
  readonly usable: boolean;
  readonly expiresAt?: string;
  readonly capabilitySummary?: unknown;
  readonly capabilities: unknown;
}

/** The challenge another agent sent, which this agent answers by presenting its Mapae. */
export interface HolderChallengeAnswer {
  readonly audience: string;
  readonly challenge: string;
}

export interface HolderPresentation {
  readonly token: string;
  /** Proof for the challenge being answered, or `null` for a Mapae without a bound agent key. */
  readonly proof: string | null;
  readonly mapaeId: string;
  readonly version: number;
  readonly expiresAt?: string;
}

export type HolderVerifyPeerResult =
  | {
      readonly valid: true;
      readonly claims: MapaeTokenClaims;
      readonly kid: string;
      /** The verified proof, or `null` for a Mapae without a bound agent key. */
      readonly proof: MapaePeerProofClaims | null;
    }
  | Exclude<VerifyMapaeResult, { readonly valid: true }>
  | {
      readonly valid: false;
      readonly reason: MapaePeerProofFailureReason;
      readonly detail?: string;
    };

export interface HolderSendRequest {
  readonly url: string;
  readonly method?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string;
}

export interface HolderSendResult {
  readonly status: number;
  readonly statusText: string;
  readonly contentType: string | null;
  readonly location: string | null;
  readonly body: string;
  readonly truncated: boolean;
}

export interface HolderContext {
  whoami(): Promise<HolderWhoami>;
  /** Opens a single-use challenge for another agent to answer with its Mapae. */
  challenge(): Promise<MapaePeerChallenge>;
  /**
   * Shows this agent's Mapae in answer to another agent's challenge. A Mapae bound to an agent
   * key is shown only with a proof for that challenge.
   */
  present(answer?: HolderChallengeAnswer): Promise<HolderPresentation>;
  /**
   * Identifies another agent from the Mapae it showed: the token must be genuine and live, and a
   * key-bound Mapae must come with a proof answering one of this agent's challenges.
   */
  verifyPeer(
    token: string,
    options?: { readonly proof?: string; readonly expectedIssuer?: string },
  ): Promise<HolderVerifyPeerResult>;
  /** Sends an HTTP request as this agent without showing its token. */
  send(request: HolderSendRequest): Promise<HolderSendResult>;
  getTotp(service: string): Promise<{
    readonly service: string;
    readonly code: string;
    readonly expiresInSeconds: number;
  }>;
}

interface UsableToken {
  readonly token: string;
  readonly mapaeId: string;
  readonly version: number;
  readonly expiresAt?: string;
}

interface HolderParts {
  readonly whoami: () => Promise<HolderWhoami>;
  /** This agent's token, after checking it is still usable. */
  readonly usableToken: () => Promise<UsableToken>;
  /** This agent's identifier, named as the audience of its challenges. */
  readonly ownAgentId: () => Promise<string>;
  /** Signs with this agent's key, when one is available. */
  readonly sign?: MapaeProofSigner;
  /** Checks another agent's token is genuine and live, revocation included. */
  readonly verifyToken: (token: string, expectedIssuer?: string) => Promise<VerifyMapaeResult>;
  readonly getTotp: HolderContext["getTotp"];
  /** Origins `send` may call; it refuses every other origin. */
  readonly allowedOrigins: readonly string[];
  readonly fetch: typeof globalThis.fetch;
  readonly clock: () => Date;
}

function decodeJwtClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new Error("Invalid MAPAE_TOKEN format");
  }
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
}

function hasBoundKey(token: string): boolean {
  return decodeJwtClaims(token).cnf !== undefined;
}

async function readCapped(res: Response): Promise<{ body: string; truncated: boolean }> {
  if (!res.body) return { body: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.length > MAX_SEND_RESPONSE_BYTES) {
      chunks.push(value.subarray(0, MAX_SEND_RESPONSE_BYTES - size));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    size += value.length;
  }
  return { body: Buffer.concat(chunks).toString("utf8"), truncated };
}

function buildHolder(parts: HolderParts): HolderContext {
  let verifier: Promise<MapaePeerVerifier> | undefined;
  const peerVerifier = () => {
    verifier ??= parts
      .ownAgentId()
      .then((audience) =>
        createMapaePeerVerifier({ audience, requireBoundKey: true, now: parts.clock }),
      );
    // A failed lookup is retried on the next call instead of being cached.
    verifier.catch(() => {
      verifier = undefined;
    });
    return verifier;
  };

  return {
    whoami: parts.whoami,
    getTotp: parts.getTotp,

    async challenge() {
      return (await peerVerifier()).challenge();
    },

    async present(answer) {
      const own = await parts.usableToken();
      if (!hasBoundKey(own.token)) {
        throw new Error(
          "This Mapae has no agent key, so showing it cannot identify this agent: whoever holds a copy could show it too. Ask the sponsor to reissue it with an agent key. To call an HTTP service, use mapae_fetch.",
        );
      }
      if (!answer) {
        throw new Error(
          "This Mapae is bound to an agent key, so it is shown only in answer to a challenge: ask the other agent for one (its mapae_challenge) and pass its audience and challenge. To call an HTTP service, use mapae_fetch.",
        );
      }
      if (!parts.sign) {
        throw new Error(
          "No agent key is available to answer the challenge; run the Mapae agent daemon with the agent key and set MAPAE_SOCK.",
        );
      }
      const proof = await createMapaePeerProof({
        token: own.token,
        audience: answer.audience,
        challenge: answer.challenge,
        sign: parts.sign,
      });
      return { ...own, proof };
    },

    async verifyPeer(token, options = {}) {
      const verified = await parts.verifyToken(token, options.expectedIssuer);
      if (!verified.valid) return verified;
      const checked = (await peerVerifier()).verify({
        token,
        claims: verified.claims,
        proof: options.proof,
      });
      if (!checked.valid) return checked;
      return { valid: true, claims: verified.claims, kid: verified.kid, proof: checked.proof };
    },

    async send(request) {
      let url: URL;
      try {
        url = new URL(request.url);
      } catch {
        throw new Error("url must be an absolute URL");
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") {
        throw new Error("url must be http(s)");
      }
      if (!parts.allowedOrigins.includes(url.origin)) {
        throw new Error(
          `mapae_fetch may not call ${url.origin}; allowed origins are set in MAPAE_FETCH_ORIGINS`,
        );
      }
      const mapaeFetch = createMapaeFetch({
        getToken: async () => (await parts.usableToken()).token,
        sign: parts.sign,
        allowedOrigins: parts.allowedOrigins,
        fetch: parts.fetch,
        clock: parts.clock,
      });
      const res = await mapaeFetch(url.href, {
        method: request.method ?? "GET",
        headers: request.headers,
        body: request.body,
        redirect: "manual",
        signal: AbortSignal.timeout(SEND_TIMEOUT_MS),
      });
      const { body, truncated } = await readCapped(res);
      return {
        status: res.status,
        statusText: res.statusText,
        contentType: res.headers.get("content-type"),
        location: res.headers.get("location"),
        body,
        truncated,
      };
    },
  };
}

export interface ControlPlaneHolderContextOptions {
  /** Origins `mapae_fetch` may call (default: none). */
  readonly allowedOrigins?: readonly string[];
  readonly controlPlane: MapaeControlPlane;
  readonly mapaeId: string;
  readonly getToken: () => string | Promise<string>;
  readonly keychain?: AgentKeychain;
  /** Signs with the agent key bound into the Mapae, if any. */
  readonly sign?: MapaeProofSigner;
  readonly fetch?: typeof globalThis.fetch;
  readonly clock?: () => Date;
}

function sanitizeCapabilities(
  capabilities: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [kind, binding] of Object.entries(capabilities) as Array<
    [CapabilityKind, CapabilityBinding | undefined]
  >) {
    if (!binding) continue;
    out[kind] = {
      providerId: binding.providerId,
      externalRef: binding.externalRef,
      status: binding.status,
      updatedAt: binding.updatedAt,
    };
  }
  return out;
}

/**
 * Creates a strictly Holder-scoped context backed by a MapaeControlPlane and optional AgentKeychain.
 */
export function createControlPlaneHolderContext(
  options: ControlPlaneHolderContextOptions,
): HolderContext {
  const { controlPlane, mapaeId, getToken, keychain } = options;
  const record = () => {
    const found = controlPlane.getMapae(mapaeId);
    if (!found) {
      throw new Error(`Mapae not found: ${mapaeId}`);
    }
    return found;
  };

  return buildHolder({
    async whoami() {
      const current = record();
      return {
        mapaeId: current.mapaeId,
        version: current.version,
        agentId: current.identity.agentId,
        name: current.identity.name,
        sponsor: current.identity.sponsor,
        status: current.status,
        usable: isMapaeUsable(current),
        expiresAt: current.expiresAt,
        capabilitySummary: summarizeCapabilities(current),
        capabilities: sanitizeCapabilities(current.capabilities),
      };
    },

    async usableToken() {
      const current = record();
      if (!isMapaeUsable(current)) {
        throw new Error(`Mapae ${mapaeId} is not usable (status=${current.status})`);
      }
      return {
        token: await getToken(),
        mapaeId: current.mapaeId,
        version: current.version,
        expiresAt: current.expiresAt,
      };
    },

    ownAgentId: async () => record().identity.agentId,
    sign: options.sign,
    verifyToken: (token, expectedIssuer) => controlPlane.verify(token, { expectedIssuer }),

    async getTotp(service: string) {
      if (!keychain) {
        throw new Error("Keychain is not configured for this Holder context");
      }
      const otp = await keychain.issueTotpCode(mapaeId, service);
      return {
        service,
        code: otp.code,
        expiresInSeconds: otp.expiresInSeconds,
      };
    },

    allowedOrigins: options.allowedOrigins ?? [],
    fetch: options.fetch ?? globalThis.fetch,
    clock: options.clock ?? (() => new Date()),
  });
}

export interface LiveHolderContextOptions {
  /** Origins `mapae_fetch` may call (default: none). */
  readonly allowedOrigins?: readonly string[];
  readonly token: string;
  readonly jwksUrl?: string;
  readonly serverUrl?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetch?: typeof globalThis.fetch;
  readonly clock?: () => Date;
}

function resolveJwksUrl(jwksUrl?: string, serverUrl?: string): string | undefined {
  const baseServerUrl = serverUrl?.replace(/\/+$/, "");
  return jwksUrl ?? (baseServerUrl ? `${baseServerUrl}/.well-known/jwks.json` : undefined);
}

const TOKEN_FAILURE_REASONS = new Set<string>([
  "malformed",
  "unsupported_alg",
  "unknown_kid",
  "invalid_signature",
  "expired",
  "issuer_mismatch",
  "revoked",
]);

/**
 * Checks another agent's token against the issuer's JWKS, then asks the Control Plane whether it
 * is still live, so a revoked Mapae is refused before it expires.
 */
function createPeerTokenVerifier(input: {
  readonly jwksUrl?: string;
  readonly serverUrl?: string;
  readonly fetchFn: typeof globalThis.fetch;
  readonly clock: () => Date;
}): (token: string, expectedIssuer?: string) => Promise<VerifyMapaeResult> {
  const baseServerUrl = input.serverUrl?.replace(/\/+$/, "");
  const jwksUrl = resolveJwksUrl(input.jwksUrl, baseServerUrl);
  return async (token, expectedIssuer) => {
    if (!baseServerUrl || !jwksUrl) {
      throw new Error(
        "MAPAE_SERVER_URL is required to verify peers, so that revocation can be checked",
      );
    }
    const jwksRes = await input.fetchFn(jwksUrl, {
      signal: AbortSignal.timeout(PEER_CHECK_TIMEOUT_MS),
    });
    if (!jwksRes.ok) {
      throw new Error(`Failed to fetch JWKS from ${jwksUrl}: ${jwksRes.status}`);
    }
    const jwks = (await jwksRes.json()) as JwksDocument;
    const local = await verifyMapaeToken(token, { jwks, expectedIssuer, now: input.clock() });
    if (!local.valid) return local;

    const statusRes = await input.fetchFn(`${baseServerUrl}/v1/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, expectedIssuer }),
      signal: AbortSignal.timeout(PEER_CHECK_TIMEOUT_MS),
    });
    if (!statusRes.ok) {
      throw new Error(`Failed to check Mapae status: ${statusRes.status}`);
    }
    const status = (await statusRes.json()) as { valid?: unknown; reason?: unknown };
    if (status.valid === true) return local;
    if (typeof status.reason === "string" && TOKEN_FAILURE_REASONS.has(status.reason)) {
      return {
        valid: false,
        reason: status.reason as Extract<VerifyMapaeResult, { valid: false }>["reason"],
      };
    }
    throw new Error("Control Plane returned an invalid status response");
  };
}

/**
 * Creates a live Holder context backed by a signed Mapae token, optional Control Plane URL, and env TOTP seeds.
 * It holds no agent key, so a key-bound Mapae cannot be shown or used for requests from it.
 */
export function createLiveHolderContext(options: LiveHolderContextOptions): HolderContext {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const clock = options.clock ?? (() => new Date());
  const env = options.env ?? process.env;
  const baseServerUrl = options.serverUrl?.replace(/\/+$/, "");

  async function assertUsableToken(claims: Record<string, unknown>): Promise<void> {
    const now = clock();
    if (typeof claims.exp === "number" && claims.exp * 1000 <= now.getTime()) {
      throw new Error("Mapae token is expired");
    }
    if (baseServerUrl) {
      const res = await fetchFn(`${baseServerUrl}/v1/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: options.token }),
      });
      if (!res.ok) {
        throw new Error(`Failed to verify Mapae status: ${res.status}`);
      }
      const result = (await res.json()) as VerifyMapaeResult;
      if (!result.valid) {
        throw new Error(`Mapae is not usable (reason=${result.reason})`);
      }
    }
  }

  return buildHolder({
    async whoami(): Promise<HolderWhoami> {
      const claims = decodeJwtClaims(options.token);
      const isExpired = typeof claims.exp === "number" && claims.exp * 1000 <= clock().getTime();
      return {
        mapaeId: claims.jti,
        version: claims.ver,
        agentId: claims.sub,
        name: claims.name,
        sponsor: claims.sponsorSnapshot,
        status: isExpired ? "expired" : "active",
        usable: !isExpired,
        expiresAt:
          typeof claims.exp === "number" ? new Date(claims.exp * 1000).toISOString() : undefined,
        capabilities: claims.capabilitiesSnapshot,
      };
    },

    async usableToken() {
      const claims = decodeJwtClaims(options.token);
      await assertUsableToken(claims);
      return {
        token: options.token,
        mapaeId: String(claims.jti ?? ""),
        version: Number(claims.ver ?? 1),
        expiresAt:
          typeof claims.exp === "number" ? new Date(claims.exp * 1000).toISOString() : undefined,
      };
    },

    ownAgentId: async () => String(decodeJwtClaims(options.token).sub ?? ""),
    verifyToken: createPeerTokenVerifier({
      jwksUrl: options.jwksUrl,
      serverUrl: baseServerUrl,
      fetchFn,
      clock,
    }),

    async getTotp(service: string) {
      const claims = decodeJwtClaims(options.token);
      await assertUsableToken(claims);

      const envKey = `MAPAE_TOTP_SEED_${service.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;
      const rawSeed = env[envKey];
      if (!rawSeed) {
        throw new Error(`Missing ${envKey} for 2FA TOTP generation`);
      }

      const timestampMs = clock().getTime();
      const otp = rawSeed.startsWith("otpauth://")
        ? (() => {
            const parsed = parseOtpAuthUri(rawSeed);
            return generateTotp(parsed.secret, {
              timestampMs,
              digits: parsed.digits,
              periodSeconds: parsed.periodSeconds,
              algorithm: parsed.algorithm,
            });
          })()
        : generateTotp(rawSeed, { timestampMs });

      return { service, code: otp.code, expiresInSeconds: otp.expiresInSeconds };
    },

    allowedOrigins: options.allowedOrigins ?? [],
    fetch: fetchFn,
    clock,
  });
}

export interface SocketHolderContextOptions {
  /** Origins `mapae_fetch` may call (default: none). */
  readonly allowedOrigins?: readonly string[];
  readonly client: MapaeSocketClient;
  readonly jwksUrl?: string;
  readonly serverUrl?: string;
  readonly fetch?: typeof globalThis.fetch;
  readonly clock?: () => Date;
}

/**
 * Creates a Holder context backed by the Mapae agent daemon (`MAPAE_SOCK`): the token, TOTP seeds,
 * and agent private key stay in the daemon process, which applies expiry and revocation gating.
 */
export function createSocketHolderContext(options: SocketHolderContextOptions): HolderContext {
  const { client } = options;
  const fetchFn = options.fetch ?? globalThis.fetch;
  const clock = options.clock ?? (() => new Date());

  return buildHolder({
    whoami: () => client.whoami(),
    usableToken: () => client.present(),
    ownAgentId: async () => String((await client.whoami()).agentId ?? ""),
    sign: (context, data) => client.sign(context, data),
    verifyToken: createPeerTokenVerifier({
      jwksUrl: options.jwksUrl,
      serverUrl: options.serverUrl,
      fetchFn,
      clock,
    }),
    getTotp: (service: string) => client.totp(service),
    allowedOrigins: options.allowedOrigins ?? [],
    fetch: fetchFn,
    clock,
  });
}

export interface JsonRpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: { readonly code: number; readonly message: string };
}

const HOLDER_TOOLS = [
  {
    name: "mapae_whoami",
    description:
      "Inspect the agent's own Mapae identity, sponsor, lifecycle status, and non-secret capability summaries.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mapae_challenge",
    description:
      "Start identifying another agent: returns a single-use challenge, naming this agent as its audience, to send to that agent. It answers with mapae_present; check the answer with mapae_verify.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mapae_present",
    description:
      "Show this agent's Mapae to another agent in answer to its challenge. Pass the audience and challenge it sent; the returned token and proof are accepted by that agent only, once. A Mapae bound to an agent key is shown only this way; to call an HTTP service, use mapae_fetch.",
    inputSchema: {
      type: "object",
      properties: {
        audience: {
          type: "string",
          description: "The agent you are identifying yourself to, as named in its challenge",
        },
        challenge: { type: "string", description: "The challenge that agent sent" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "mapae_verify",
    description:
      "Identify another agent from the Mapae it showed. Checks the token is genuine and live (signature, expiry, issuer, revocation) and, for a Mapae bound to an agent key, that its proof answers a challenge from this agent's mapae_challenge and is signed by that key.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "The Mapae token the other agent showed" },
        proof: { type: "string", description: "The proof it sent with the token" },
        expectedIssuer: { type: "string", description: "Optional expected issuer URL" },
      },
      required: ["token"],
      additionalProperties: false,
    },
  },
  {
    name: "mapae_fetch",
    description:
      "Send an HTTP request as this agent. The Mapae, and for a Mapae bound to an agent key a single-use request proof, are attached without showing the token.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Absolute http(s) URL" },
        method: { type: "string", description: "HTTP method (default GET)" },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Extra request headers",
        },
        body: { type: "string", description: "Request body" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "mapae_get_totp",
    description:
      "Retrieve a one-time 2FA TOTP code for a bound service without exposing the raw TOTP seed.",
    inputSchema: {
      type: "object",
      properties: {
        service: { type: "string", description: "Service identifier (e.g. github)" },
      },
      required: ["service"],
      additionalProperties: false,
    },
  },
] as const;

function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const value = args[key];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new Error(`${key} must be a string`);
  }
  return value;
}

function readHeaders(value: unknown): Record<string, string> | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("headers must be an object of strings");
  }
  const out: Record<string, string> = {};
  for (const [key, v] of Object.entries(value)) {
    if (typeof v !== "string") {
      throw new Error("headers must be an object of strings");
    }
    out[key] = v;
  }
  return out;
}

export function createMapaeMcpHandler(
  holder: HolderContext,
): (req: JsonRpcRequest) => Promise<JsonRpcResponse | null> {
  return async (req: JsonRpcRequest): Promise<JsonRpcResponse | null> => {
    const id = req.id ?? null;

    if (req.method === "notifications/initialized" || req.id === undefined) {
      return null;
    }

    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "agent-mapae-mcp", version: "0.0.1" },
        },
      };
    }

    if (req.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (req.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: HOLDER_TOOLS },
      };
    }

    if (req.method === "tools/call") {
      const params = req.params ?? {};
      const name = typeof params.name === "string" ? params.name : "";
      const args = (
        typeof params.arguments === "object" && params.arguments !== null ? params.arguments : {}
      ) as Record<string, unknown>;

      try {
        let payload: unknown;
        if (name === "mapae_whoami") {
          payload = await holder.whoami();
        } else if (name === "mapae_challenge") {
          payload = await holder.challenge();
        } else if (name === "mapae_present") {
          const audience = optionalString(args, "audience");
          const challenge = optionalString(args, "challenge");
          if ((audience === undefined) !== (challenge === undefined)) {
            throw new Error("mapae_present needs both audience and challenge, or neither");
          }
          payload = await holder.present(
            audience !== undefined && challenge !== undefined ? { audience, challenge } : undefined,
          );
        } else if (name === "mapae_verify") {
          if (typeof args.token !== "string" || args.token.length === 0) {
            throw new Error("mapae_verify requires a non-empty token string");
          }
          payload = await holder.verifyPeer(args.token, {
            proof: optionalString(args, "proof"),
            expectedIssuer: optionalString(args, "expectedIssuer"),
          });
        } else if (name === "mapae_fetch") {
          if (typeof args.url !== "string" || args.url.length === 0) {
            throw new Error("mapae_fetch requires a url string");
          }
          payload = await holder.send({
            url: args.url,
            method: optionalString(args, "method"),
            headers: readHeaders(args.headers),
            body: optionalString(args, "body"),
          });
        } else if (name === "mapae_get_totp") {
          if (typeof args.service !== "string" || args.service.length === 0) {
            throw new Error("mapae_get_totp requires a non-empty service string");
          }
          payload = await holder.getTotp(args.service);
        } else {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown or unauthorized tool: ${name}` },
          };
        }

        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: err instanceof Error ? err.message : String(err),
              },
            ],
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    };
  };
}

export function startStdioMcpServer(
  holder: HolderContext,
  io: { readonly input?: Readable; readonly output?: Writable } = {},
): { close: () => void } {
  const input = io.input ?? process.stdin;
  const output = io.output ?? process.stdout;
  const handle = createMapaeMcpHandler(holder);

  const rl = createInterface({ input, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    void (async () => {
      try {
        const req = JSON.parse(trimmed) as JsonRpcRequest;
        const res = await handle(req);
        if (res) {
          output.write(`${JSON.stringify(res)}\n`);
        }
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          })}\n`,
        );
      }
    })();
  });

  return {
    close: () => rl.close(),
  };
}
