#!/usr/bin/env node
import type { SigningAlgorithm } from "@agent-mapae/core";
import { runDemo } from "./demo.js";
import { loadProvidersFromEnv } from "./env.js";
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
  console.log("  agent-mapae serve [--port 3700] [--host 0.0.0.0] [--issuer https://mapae.example.org] [--pqc]");
  process.exit(0);
}

const command = args.find((a) => !a.startsWith("-")) ?? "demo";

if (command === "demo") {
  const pqc = args.includes("--pqc");
  await runDemo({ pqc });
} else if (command === "serve") {
  const port = Number(readFlagValue("--port") ?? process.env.PORT ?? "3700");
  const host = readFlagValue("--host") ?? process.env.HOST ?? "0.0.0.0";
  const issuer = readFlagValue("--issuer") ?? process.env.MAPAE_ISSUER ?? "https://mapae.example.org";
  const pqc = args.includes("--pqc") || process.env.MAPAE_SIGNING_ALGORITHM === "ML-DSA-65";
  const signingAlgorithm: SigningAlgorithm = pqc ? "ML-DSA-65" : "EdDSA";

  const { registry, activeProviders } = loadProvidersFromEnv(process.env);
  const { server } = createMapaeHttpServer({ issuer, signingAlgorithm, providers: registry });
  server.listen(port, host, () => {
    console.log(
      `agent-mapae control plane listening on http://${host}:${port} (alg=${signingAlgorithm}, providers=${JSON.stringify(activeProviders)})`,
    );
  });
} else {
  console.error(`Unknown command: ${command}`);
  process.exit(1);
}
