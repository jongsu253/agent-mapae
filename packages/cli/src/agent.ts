import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadAgentPrivateKeyFile,
  loadTotpSeedsFromEnv,
  startMapaeAgentDaemon,
  type MapaeAgentDaemon,
} from "@agent-mapae/agent-socket";

export interface RunAgentDaemonOptions {
  /** Socket path; defaults to a fresh 0700 directory under the OS temp dir. */
  readonly socketPath?: string;
  /** Environment to read secrets from. Secret entries are deleted from it once loaded. */
  readonly env: Record<string, string | undefined>;
}

export interface RunningAgentDaemon {
  readonly daemon: MapaeAgentDaemon;
  /** Shell lines to `eval`, in the style of ssh-agent. */
  readonly exportLines: string;
  close(): Promise<void>;
}

function shellQuote(value: string): string {
  return /^[A-Za-z0-9_./:-]+$/.test(value) ? value : `'${value.replace(/'/g, "'\\''")}'`;
}

export function formatAgentExportLines(socketPath: string, pid: number): string {
  return [
    `MAPAE_SOCK=${shellQuote(socketPath)}; export MAPAE_SOCK;`,
    `MAPAE_AGENT_PID=${pid}; export MAPAE_AGENT_PID;`,
    `echo Agent pid ${pid};`,
  ].join("\n");
}

/**
 * Loads the agent's secrets from `env` (`MAPAE_TOKEN`, `MAPAE_TOTP_SEED_<SERVICE>`,
 * `MAPAE_AGENT_KEY_FILE`, optional `MAPAE_SERVER_URL`), removes them from `env`, and starts the
 * Mapae agent daemon on a Unix socket.
 */
export async function runAgentDaemon(options: RunAgentDaemonOptions): Promise<RunningAgentDaemon> {
  const { env } = options;
  const token = env.MAPAE_TOKEN;
  if (!token) {
    throw new Error("Missing MAPAE_TOKEN: the agent daemon needs the agent's signed Mapae token");
  }
  const totpSeeds = loadTotpSeedsFromEnv(env);
  const keyFile = env.MAPAE_AGENT_KEY_FILE;
  const agentPrivateKey = keyFile ? await loadAgentPrivateKeyFile(keyFile) : undefined;

  delete env.MAPAE_TOKEN;
  for (const service of Object.keys(totpSeeds)) {
    delete env[`MAPAE_TOTP_SEED_${service}`];
  }

  const createdDir = options.socketPath ? undefined : await mkdtemp(join(tmpdir(), "agent-mapae-"));
  const socketPath = options.socketPath ?? join(createdDir as string, `agent.${process.pid}.sock`);

  let daemon: MapaeAgentDaemon;
  try {
    daemon = await startMapaeAgentDaemon({
      socketPath,
      token,
      totpSeeds,
      agentPrivateKey,
      serverUrl: env.MAPAE_SERVER_URL,
    });
  } catch (err) {
    if (createdDir) await rm(createdDir, { recursive: true, force: true });
    throw err;
  }

  return {
    daemon,
    exportLines: formatAgentExportLines(socketPath, process.pid),
    async close() {
      await daemon.close();
      if (createdDir) await rm(createdDir, { recursive: true, force: true });
    },
  };
}
