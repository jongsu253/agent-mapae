#!/usr/bin/env node
import {
  MapaeControlPlane,
  verifyMapaeToken,
  type JwksDocument,
} from "@agent-mapae/core";
import { AgentKeychain, generateTotp } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createControlPlaneHolderContext,
  startStdioMcpServer,
  type HolderContext,
} from "./server.js";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.error("Usage: agent-mapae-mcp [--demo]");
  console.error("  --demo   Start with an in-memory demo agent Mapae and sample TOTP seed");
  process.exit(0);
}

const isDemo = args.includes("--demo") || !process.env.MAPAE_TOKEN;

async function buildHolder(): Promise<HolderContext> {
  if (isDemo) {
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.example.org",
      providers: createMockProviderRegistry(),
    });
    const keychain = new AgentKeychain(cp);
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_acme", sponsorId: "usr_alice", domain: "acme.example" },
      actorId: "usr_alice",
      capabilities: ["email", "wallet", "verification"],
    });
    await keychain.storeTotpSeed(
      issued.record.mapaeId,
      "github",
      "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    );

    console.error(
      `[agent-mapae-mcp] demo mode active (mapaeId=${issued.record.mapaeId}, agentId=${issued.record.identity.agentId})`,
    );

    return createControlPlaneHolderContext({
      controlPlane: cp,
      mapaeId: issued.record.mapaeId,
      getToken: () => issued.token,
      keychain,
    });
  }

  const token = process.env.MAPAE_TOKEN!;
  const jwksUrl =
    process.env.MAPAE_JWKS_URL ??
    (process.env.MAPAE_SERVER_URL
      ? `${process.env.MAPAE_SERVER_URL.replace(/\/+$/, "")}/.well-known/jwks.json`
      : undefined);

  const decodeClaims = (t: string): Record<string, unknown> => {
    const parts = t.split(".");
    if (parts.length !== 3) throw new Error("Invalid MAPAE_TOKEN format");
    return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
  };

  return {
    async whoami() {
      const claims = decodeClaims(token);
      return {
        mapaeId: claims.jti,
        version: claims.ver,
        agentId: claims.sub,
        name: claims.name,
        sponsor: claims.sponsorSnapshot,
        capabilities: claims.capabilitiesSnapshot,
        exp: claims.exp,
      };
    },
    async present() {
      const claims = decodeClaims(token);
      return {
        token,
        mapaeId: String(claims.jti ?? ""),
        version: Number(claims.ver ?? 1),
        expiresAt:
          typeof claims.exp === "number" ? new Date(claims.exp * 1000).toISOString() : undefined,
      };
    },
    async verifyPeer(peerToken: string, expectedIssuer?: string) {
      if (!jwksUrl) {
        throw new Error("MAPAE_JWKS_URL or MAPAE_SERVER_URL is required to verify peers");
      }
      const res = await fetch(jwksUrl);
      if (!res.ok) {
        throw new Error(`Failed to fetch JWKS from ${jwksUrl}: ${res.status}`);
      }
      const jwks = (await res.json()) as JwksDocument;
      return verifyMapaeToken(peerToken, { jwks, expectedIssuer });
    },
    async getTotp(service: string) {
      const envKey = `MAPAE_TOTP_SEED_${service.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;
      const seed = process.env[envKey];
      if (!seed) {
        throw new Error(`Missing ${envKey} for 2FA TOTP generation`);
      }
      const otp = generateTotp(seed);
      return { service, code: otp.code, expiresInSeconds: otp.expiresInSeconds };
    },
  };
}

const holder = await buildHolder();
startStdioMcpServer(holder);
