#!/usr/bin/env node
import { MapaeControlPlane } from "@agent-mapae/core";
import { AgentKeychain } from "@agent-mapae/provider-auth";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";
import {
  createControlPlaneHolderContext,
  createLiveHolderContext,
  startStdioMcpServer,
  type HolderContext,
} from "./server.js";

const args = process.argv.slice(2);

if (args.includes("--help") || args.includes("-h")) {
  console.error("Usage: agent-mapae-mcp [--demo]");
  console.error("  --demo   Start with an in-memory demo agent Mapae and sample TOTP seed");
  console.error("  Live mode requires MAPAE_TOKEN to be set (fail-closed otherwise).");
  process.exit(0);
}

const isDemo = args.includes("--demo");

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

  const token = process.env.MAPAE_TOKEN;
  if (!token) {
    console.error(
      "Missing MAPAE_TOKEN. Set MAPAE_TOKEN for live mode or pass --demo for an in-memory demo agent.",
    );
    process.exit(1);
  }

  return createLiveHolderContext({
    token,
    jwksUrl: process.env.MAPAE_JWKS_URL,
    serverUrl: process.env.MAPAE_SERVER_URL,
    env: process.env,
  });
}

const holder = await buildHolder();
startStdioMcpServer(holder);
