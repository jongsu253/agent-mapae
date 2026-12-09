import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import {
  isMapaeUsable,
  summarizeCapabilities,
  type CapabilityBinding,
  type CapabilityKind,
  type MapaeControlPlane,
  type VerifyMapaeResult,
} from "@agent-mapae/core";
import type { AgentKeychain } from "@agent-mapae/provider-auth";

export interface HolderContext {
  whoami(): Promise<Record<string, unknown>>;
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
        typeof params.arguments === "object" && params.arguments !== null
          ? params.arguments
          : {}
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
