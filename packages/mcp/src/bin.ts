#!/usr/bin/env node
import { createMapaeSocketClient } from "@agent-mapae/agent-socket";
import { generateKeyPairSync, sign as signBytes } from "node:crypto";
import {
  MapaeControlPlane,
  buildAgentSignaturePayload,
  formatAgentPublicKey,
} from "@agent-mapae/core";
import { AgentKeychain } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createControlPlaneHolderContext,
  createLiveHolderContext,
  createSocketHolderContext,
  parseAllowedOrigins,
  startStdioMcpServer,
  type HolderContext,
} from "./server.js";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.error("Usage: agent-mapae-mcp [--demo]");
  console.error("  --demo   Start with an in-memory demo agent Mapae and sample TOTP seed");
  console.error(
    "  Live mode uses the Mapae agent daemon at MAPAE_SOCK, or else MAPAE_TOKEN (fail-closed if neither is set).",
  );
  process.exit(0);
}

const isDemo = args.includes("--demo");
const allowedOrigins = parseAllowedOrigins(process.env.MAPAE_FETCH_ORIGINS);

async function buildHolder(): Promise<HolderContext> {
  if (isDemo) {
    const cp = new MapaeControlPlane({
      issuer: "https://mapae.example.org",
      providers: createMockProviderRegistry(),
    });
    const keychain = new AgentKeychain(cp);
    const agentKey = generateKeyPairSync("ed25519");
    const issued = await cp.issue({
      name: "Zero",
      sponsor: { organizationId: "org_acme", sponsorId: "usr_alice", domain: "acme.example" },
      actorId: "usr_alice",
      capabilities: ["email", "wallet", "verification"],
      publicKey: formatAgentPublicKey(agentKey.publicKey),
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
      allowedOrigins,
      sign: (context, data) => ({
        signature: signBytes(
          null,
          buildAgentSignaturePayload(context, data),
          agentKey.privateKey,
        ).toString("base64url"),
      }),
    });
  }

  const socketPath = process.env.MAPAE_SOCK;
  if (socketPath) {
    const client = createMapaeSocketClient({ socketPath });
    try {
      await client.whoami();
    } catch (err) {
      console.error(
        `[agent-mapae-mcp] ${err instanceof Error ? err.message : String(err)}. Start the daemon with \`agent-mapae agent\` or unset MAPAE_SOCK.`,
      );
      process.exit(1);
    }
    console.error(`[agent-mapae-mcp] using Mapae agent daemon at ${socketPath}`);
    return createSocketHolderContext({
      client,
      jwksUrl: process.env.MAPAE_JWKS_URL,
      serverUrl: process.env.MAPAE_SERVER_URL,
      allowedOrigins,
    });
  }

  const token = process.env.MAPAE_TOKEN;
  if (!token) {
    console.error(
      "Missing MAPAE_SOCK or MAPAE_TOKEN. Start `agent-mapae agent` and set MAPAE_SOCK, set MAPAE_TOKEN, or pass --demo for an in-memory demo agent.",
    );
    process.exit(1);
  }

  return createLiveHolderContext({
    token,
    jwksUrl: process.env.MAPAE_JWKS_URL,
    serverUrl: process.env.MAPAE_SERVER_URL,
    env: process.env,
    allowedOrigins,
  });
}

const holder = await buildHolder();
startStdioMcpServer(holder);
