import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import {
  isMapaeUsable,
  summarizeCapabilities,
  verifyMapaeToken,
  type CapabilityBinding,
  type CapabilityKind,
  type JwksDocument,
  type MapaeControlPlane,
  type VerifyMapaeResult,
} from "@agent-mapae/core";
import type { MapaeSocketClient } from "@agent-mapae/agent-socket";
import { generateTotp, parseOtpAuthUri, type AgentKeychain } from "@agent-mapae/provider-auth";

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

export interface HolderContext {
  whoami(): Promise<HolderWhoami>;
  present(): Promise<{
    readonly token: string;
    readonly mapaeId: string;
    readonly version: number;
    readonly expiresAt?: string;
  }>;
  verifyPeer(token: string, expectedIssuer?: string): Promise<VerifyMapaeResult>;
  getTotp(service: string): Promise<{
    readonly service: string;
    readonly code: string;
    readonly expiresInSeconds: number;
  }>;
}

export interface ControlPlaneHolderContextOptions {
  readonly controlPlane: MapaeControlPlane;
  readonly mapaeId: string;
  readonly getToken: () => string | Promise<string>;
  readonly keychain?: AgentKeychain;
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

  return {
    async whoami() {
      const record = controlPlane.getMapae(mapaeId);
      if (!record) {
        throw new Error(`Mapae not found: ${mapaeId}`);
      }
      return {
        mapaeId: record.mapaeId,
        version: record.version,
        agentId: record.identity.agentId,
        name: record.identity.name,
        sponsor: record.identity.sponsor,
        status: record.status,
        usable: isMapaeUsable(record),
        expiresAt: record.expiresAt,
        capabilitySummary: summarizeCapabilities(record),
        capabilities: sanitizeCapabilities(record.capabilities),
      };
    },

    async present() {
      const record = controlPlane.getMapae(mapaeId);
      if (!record) {
        throw new Error(`Mapae not found: ${mapaeId}`);
      }
      if (!isMapaeUsable(record)) {
        throw new Error(`Mapae ${mapaeId} is not usable (status=${record.status})`);
      }
      const token = await getToken();
      return {
        token,
        mapaeId: record.mapaeId,
        version: record.version,
        expiresAt: record.expiresAt,
      };
    },

    async verifyPeer(token: string, expectedIssuer?: string) {
      return controlPlane.verify(token, { expectedIssuer });
    },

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
  };
}

export interface LiveHolderContextOptions {
  readonly token: string;
  readonly jwksUrl?: string;
  readonly serverUrl?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetch?: typeof globalThis.fetch;
  readonly clock?: () => Date;
}

function decodeJwtClaims(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new Error("Invalid MAPAE_TOKEN format");
  }
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
}

function resolveJwksUrl(jwksUrl?: string, serverUrl?: string): string | undefined {
  const baseServerUrl = serverUrl?.replace(/\/+$/, "");
  return jwksUrl ?? (baseServerUrl ? `${baseServerUrl}/.well-known/jwks.json` : undefined);
}

async function verifyPeerAgainstJwks(input: {
  readonly jwksUrl?: string;
  readonly fetchFn: typeof globalThis.fetch;
  readonly now: Date;
  readonly peerToken: string;
  readonly expectedIssuer?: string;
}): Promise<VerifyMapaeResult> {
  if (!input.jwksUrl) {
    throw new Error("MAPAE_JWKS_URL or MAPAE_SERVER_URL is required to verify peers");
  }
  const res = await input.fetchFn(input.jwksUrl);
  if (!res.ok) {
    throw new Error(`Failed to fetch JWKS from ${input.jwksUrl}: ${res.status}`);
  }
  const jwks = (await res.json()) as JwksDocument;
  return verifyMapaeToken(input.peerToken, {
    jwks,
    expectedIssuer: input.expectedIssuer,
    now: input.now,
  });
}

/**
 * Creates a live Holder context backed by a signed Mapae token, optional Control Plane URL, and env TOTP seeds.
 */
export function createLiveHolderContext(options: LiveHolderContextOptions): HolderContext {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const clock = options.clock ?? (() => new Date());
  const env = options.env ?? process.env;
  const baseServerUrl = options.serverUrl?.replace(/\/+$/, "");
  const jwksUrl = resolveJwksUrl(options.jwksUrl, baseServerUrl);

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

  return {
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

    async present() {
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

    async verifyPeer(peerToken: string, expectedIssuer?: string) {
      return verifyPeerAgainstJwks({ jwksUrl, fetchFn, now: clock(), peerToken, expectedIssuer });
    },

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
  };
}

export interface SocketHolderContextOptions {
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
  const jwksUrl = resolveJwksUrl(options.jwksUrl, options.serverUrl);

  return {
    whoami: () => client.whoami(),
    present: () => client.present(),
    async verifyPeer(peerToken: string, expectedIssuer?: string) {
      return verifyPeerAgainstJwks({ jwksUrl, fetchFn, now: clock(), peerToken, expectedIssuer });
    },
    getTotp: (service: string) => client.totp(service),
  };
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
    name: "mapae_present",
    description:
      "Obtain the agent's current signed Mapae token for presenting identity to an external service.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "mapae_verify",
    description: "Verify a peer agent's Mapae token against the Control Plane JWKS.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "Signed Mapae JWS token to verify" },
        expectedIssuer: { type: "string", description: "Optional expected issuer URL" },
      },
      required: ["token"],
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
        } else if (name === "mapae_present") {
          payload = await holder.present();
        } else if (name === "mapae_verify") {
          if (typeof args.token !== "string" || args.token.length === 0) {
            throw new Error("mapae_verify requires a non-empty token string");
          }
          const expectedIssuer =
            typeof args.expectedIssuer === "string" ? args.expectedIssuer : undefined;
          payload = await holder.verifyPeer(args.token, expectedIssuer);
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
