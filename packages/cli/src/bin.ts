#!/usr/bin/env node
import { MapaeControlPlane, ProviderRegistry, type SigningAlgorithm } from "@agent-mapae/core";
import { AgentKeychain } from "@agent-mapae/provider-auth";
import { runDemo } from "./demo.js";
import { loadProvidersFromEnv } from "./env.js";
import { runOtp, runVerify, runWhoami } from "./holder.js";
import { createMapaeHttpServer } from "./server.js";

const args = process.argv.slice(2);

function readFlagValue(flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

if (args.includes("--help") || args.includes("-h")) {
  console.log("Usage:");
  console.log("  agent-mapae demo [--pqc]");
  console.log(
    "  agent-mapae serve [--port 3700] [--host 127.0.0.1] [--issuer https://mapae.example.org] [--pqc] [--allow-unauthenticated]",
  );
  console.log("  agent-mapae whoami [--token <jwt>]");
  console.log("  agent-mapae verify <token> --jwks <path-or-url> [--issuer <url>]");
  console.log("  agent-mapae otp <service> [--env <VAR_NAME>]");
  process.exit(0);
}

const command = args.find((a) => !a.startsWith("-")) ?? "demo";

if (command === "demo") {
  const pqc = args.includes("--pqc");
  await runDemo({ pqc });
} else if (command === "serve") {
  const rawPort = readFlagValue("--port") ?? process.env.PORT ?? "3700";
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    console.error(`Invalid port: ${rawPort}`);
    process.exit(1);
  }

  const host = readFlagValue("--host") ?? process.env.HOST ?? "127.0.0.1";
  const issuer =
    readFlagValue("--issuer") ?? process.env.MAPAE_ISSUER ?? "https://mapae.example.org";
  const pqc = args.includes("--pqc") || process.env.MAPAE_SIGNING_ALGORITHM === "ML-DSA-65";
  const signingAlgorithm: SigningAlgorithm = pqc ? "ML-DSA-65" : "EdDSA";
  const apiKey = process.env.MAPAE_API_KEY;
  const maxWalletBudgetUsd = process.env.MAPAE_MAX_WALLET_BUDGET_USD
    ? Number(process.env.MAPAE_MAX_WALLET_BUDGET_USD)
    : 1000;

  const registry = new ProviderRegistry();
  const controlPlane = new MapaeControlPlane({ issuer, signingAlgorithm, providers: registry });
  const keychain = new AgentKeychain(controlPlane);
  const { activeProviders, hasRealProvider } = loadProvidersFromEnv(process.env, {
    registry,
    keychain,
  });

  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  const allowUnauthenticated =
    args.includes("--allow-unauthenticated") || process.env.MAPAE_ALLOW_UNAUTHENTICATED === "true";
  if ((hasRealProvider || !isLoopback) && !apiKey && !allowUnauthenticated) {
    console.error(
      "Refusing to start without MAPAE_API_KEY when real providers are enabled or binding to a non-loopback host. Set MAPAE_API_KEY or pass --allow-unauthenticated for local testing.",
    );
    process.exit(1);
  }

  const { server } = createMapaeHttpServer({
    issuer,
    signingAlgorithm,
    providers: registry,
    controlPlane,
    apiKey,
    maxWalletBudgetUsd,
  });

  server.listen(port, host, () => {
    console.log(
      `agent-mapae control plane listening on http://${host}:${port} (alg=${signingAlgorithm}, auth=${apiKey ? "bearer" : "open-local"}, providers=${JSON.stringify(activeProviders)})`,
    );
  });
} else if (command === "whoami") {
  const token = readFlagValue("--token") ?? process.env.MAPAE_TOKEN;
  if (!token) {
    console.error("Missing Mapae token: pass --token <jwt> or set MAPAE_TOKEN");
    process.exit(1);
  }
  const summary = runWhoami(token);
  console.log(JSON.stringify(summary, null, 2));
} else if (command === "verify") {
  const cmdIdx = args.indexOf("verify");
  const token = args.slice(cmdIdx + 1).find((a) => !a.startsWith("-"));
  const jwksSource =
    readFlagValue("--jwks") ??
    process.env.MAPAE_JWKS_URL ??
    (process.env.MAPAE_SERVER_URL
      ? `${process.env.MAPAE_SERVER_URL.replace(/\/+$/, "")}/.well-known/jwks.json`
      : undefined);
  if (!token || !jwksSource) {
    console.error("Usage: agent-mapae verify <token> --jwks <path-or-url> [--issuer <url>]");
    process.exit(1);
  }
  const expectedIssuer = readFlagValue("--issuer");
  const result = await runVerify({ token, jwksSource, expectedIssuer });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.valid ? 0 : 1);
} else if (command === "otp") {
  const cmdIdx = args.indexOf("otp");
  const service = args.slice(cmdIdx + 1).find((a) => !a.startsWith("-"));
  if (!service) {
    console.error("Usage: agent-mapae otp <service> [--env <VAR_NAME>]");
    process.exit(1);
  }
  const otp = runOtp({ service, envVarName: readFlagValue("--env") });
  console.log(JSON.stringify(otp, null, 2));
} else {
  console.error(`Unknown command: ${command}`);
  process.exit(1);
}
