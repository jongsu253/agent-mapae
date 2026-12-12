#!/usr/bin/env node
import { createMapaeSocketClient, generateAgentKeyFile } from "@agent-mapae/agent-socket";
import { runAgentDaemon } from "./agent.js";
import { runDemo } from "./demo.js";
import { createServerFromEnv } from "./env.js";
import { runOtp, runVerify, runWhoami } from "./holder.js";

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
    "  agent-mapae serve [--port 3700] [--host 127.0.0.1] [--issuer https://mapae.example.org] [--pqc] [--allow-unauthenticated] [--a2a-cards]",
  );
  console.log("  agent-mapae whoami [--token <jwt>]");
  console.log("  agent-mapae verify <token> --jwks <path-or-url> [--issuer <url>]");
  console.log("  agent-mapae otp <service> [--env <VAR_NAME>]");
  console.log("  agent-mapae agent --secrets-file <path> [--sock <path>]");
  console.log("  agent-mapae agent keygen --out <path>");
  console.log("");
  console.log("When MAPAE_SOCK is set, whoami and otp ask the Mapae agent daemon instead of");
  console.log("reading MAPAE_TOKEN / MAPAE_TOTP_SEED_<SERVICE> (explicit --token / --env win).");
  process.exit(0);
}

/** Prints a one-line error and exits 1 when the agent daemon cannot answer. */
async function exitOnSocketError<T>(pending: Promise<T>): Promise<T> {
  try {
    return await pending;
  } catch (err) {
    console.error(`agent-mapae: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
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

  let configured;
  try {
    configured = createServerFromEnv({
      ...process.env,
      HOST: readFlagValue("--host") ?? process.env.HOST,
      MAPAE_ISSUER: readFlagValue("--issuer") ?? process.env.MAPAE_ISSUER,
      ...(args.includes("--pqc") && { MAPAE_SIGNING_ALGORITHM: "ML-DSA-65" }),
      ...(args.includes("--a2a-cards") && { MAPAE_A2A_CARDS: "true" }),
      ...(args.includes("--allow-unauthenticated") && { MAPAE_ALLOW_UNAUTHENTICATED: "true" }),
    });
  } catch (err) {
    console.error(
      `agent-mapae serve: ${err instanceof Error ? err.message : "Invalid server configuration"}`,
    );
    process.exit(1);
  }
  const { server, host, signingAlgorithm, authenticated, activeProviders } = configured;
  server.listen(port, host, () => {
    const address = server.address();
    const boundPort = address && typeof address !== "string" ? address.port : port;
    console.log(
      `agent-mapae control plane listening on http://${host}:${boundPort} (alg=${signingAlgorithm}, auth=${authenticated ? "bearer" : "open-local"}, providers=${JSON.stringify(activeProviders)})`,
    );
  });
  const shutdown = () => server.close();
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
} else if (command === "whoami") {
  const explicitToken = readFlagValue("--token");
  const socketPath = process.env.MAPAE_SOCK;
  if (!explicitToken && socketPath) {
    const summary = await exitOnSocketError(createMapaeSocketClient({ socketPath }).whoami());
    console.log(JSON.stringify(summary, null, 2));
    process.exit(0);
  }
  const token = explicitToken ?? process.env.MAPAE_TOKEN;
  if (!token) {
    console.error("Missing Mapae token: pass --token <jwt>, set MAPAE_SOCK, or set MAPAE_TOKEN");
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
  const envVarName = readFlagValue("--env");
  const socketPath = process.env.MAPAE_SOCK;
  const otp =
    !envVarName && socketPath
      ? await exitOnSocketError(createMapaeSocketClient({ socketPath }).totp(service))
      : runOtp({ service, envVarName });
  console.log(JSON.stringify(otp, null, 2));
} else if (command === "agent") {
  const cmdIdx = args.indexOf("agent");
  const sub = args[cmdIdx + 1];
  if (sub === "keygen") {
    const out = readFlagValue("--out");
    if (!out) {
      console.error("Usage: agent-mapae agent keygen --out <path>");
      process.exit(1);
    }
    const { publicKey } = await generateAgentKeyFile(out);
    console.error(`Wrote Ed25519 agent private key to ${out} (mode 0600).`);
    console.error(
      "Pass the public key below as IssueMapaeRequest.publicKey when issuing the Mapae,",
    );
    console.error("then start the daemon with MAPAE_AGENT_KEY_FILE pointing at the key file.");
    console.log(publicKey);
    process.exit(0);
  }

  const secretsFile = readFlagValue("--secrets-file");
  if (args.includes("--secrets-file") && (!secretsFile || secretsFile.startsWith("-"))) {
    console.error("Usage: agent-mapae agent --secrets-file <path> [--sock <path>]");
    process.exit(1);
  }

  let running;
  try {
    running = await runAgentDaemon({
      socketPath: readFlagValue("--sock"),
      secretsFile,
      env: process.env,
    });
  } catch (err) {
    console.error(`agent-mapae agent: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
  for (const warning of running.warnings) console.error(`agent-mapae agent: warning: ${warning}`);
  console.log(running.exportLines);
  console.error(
    `agent-mapae agent listening on ${running.daemon.socketPath}${running.daemon.publicKey ? ` (agent key ${running.daemon.publicKey})` : ""}`,
  );
  const shutdown = () => {
    void running.close().finally(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  process.once("SIGHUP", shutdown);
} else {
  console.error(`Unknown command: ${command}`);
  process.exit(1);
}
