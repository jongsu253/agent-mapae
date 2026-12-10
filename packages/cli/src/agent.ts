import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  loadAgentPrivateKeyFile,
  loadAgentSecretsFile,
  loadTotpSeedsFromEnv,
  startMapaeAgentDaemon,
  type MapaeAgentDaemon,
} from "@agent-mapae/agent-socket";

export interface RunAgentDaemonOptions {
  /** Socket path; defaults to a fresh 0700 directory under the OS temp dir. */
  readonly socketPath?: string;
  /**
   * Dotenv-format file holding `MAPAE_TOKEN` and `MAPAE_TOTP_SEED_<SERVICE>` (and optionally
   * `MAPAE_AGENT_KEY_FILE` / `MAPAE_SERVER_URL`). When set, secrets are read only from this file.
   */
  readonly secretsFile?: string;
  /**
   * Process environment. Supplies secrets only when no secrets file is given (compatibility
   * mode); non-secret settings (`MAPAE_AGENT_KEY_FILE`, `MAPAE_SERVER_URL`) may come from here.
   */
  readonly env: Record<string, string | undefined>;
}

export interface RunningAgentDaemon {
  readonly daemon: MapaeAgentDaemon;
  /**
   * ssh-agent-style `MAPAE_SOCK=...; export MAPAE_SOCK;` lines. The daemon stays in the
   * foreground, so `eval "$(agent-mapae agent)"` would hang: start it in the background with a
   * known `--sock` path, or redirect stdout to a file and source that file once it is written.
   */
  readonly exportLines: string;
  /** Operator warnings to print on stderr (never contain secrets). */
  readonly warnings: readonly string[];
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

const SECRET_ENV_PATTERN = /^(MAPAE_TOKEN|MAPAE_TOTP_SEED_.+)$/;

/**
 * Loads the agent's secrets (from `secretsFile`, or else from `env` in compatibility mode) and
 * starts the Mapae agent daemon on a Unix socket.
 */
export async function runAgentDaemon(options: RunAgentDaemonOptions): Promise<RunningAgentDaemon> {
  const { env } = options;
  const warnings: string[] = [];
  const envSecretNames = Object.keys(env).filter((key) => SECRET_ENV_PATTERN.test(key) && env[key]);

  let source: Readonly<Record<string, string | undefined>>;
  if (options.secretsFile) {
    const fromFile = await loadAgentSecretsFile(options.secretsFile);
    source = {
      MAPAE_AGENT_KEY_FILE: env.MAPAE_AGENT_KEY_FILE,
      MAPAE_SERVER_URL: env.MAPAE_SERVER_URL,
      ...fromFile,
    };
    if (envSecretNames.length > 0) {
      warnings.push(
        `Ignoring ${envSecretNames.join(", ")} from the environment because --secrets-file is set. They are still readable to same-user processes through this process's environment block (ps eww, /proc/<pid>/environ); unset them before starting the daemon.`,
      );
    }
  } else {
    source = env;
    if (envSecretNames.length > 0) {
      warnings.push(
        `Secrets were read from the environment (${envSecretNames.join(", ")}). The process start-time environment stays readable to same-user processes (ps eww, /proc/<pid>/environ) for the daemon's lifetime. Use --secrets-file instead.`,
      );
    }
  }

  const token = source.MAPAE_TOKEN;
  if (!token) {
    throw new Error(
      "Missing MAPAE_TOKEN: put the agent's signed Mapae token in the --secrets-file (or the environment)",
    );
  }
  const totpSeeds = loadTotpSeedsFromEnv(source);
  const keyFile = source.MAPAE_AGENT_KEY_FILE;
  const agentPrivateKey = keyFile ? await loadAgentPrivateKeyFile(keyFile) : undefined;
  const serverUrl = source.MAPAE_SERVER_URL;
  if (!serverUrl) {
    warnings.push(
      "MAPAE_SERVER_URL is not set: only token expiry is checked, so a revoked or suspended Mapae keeps working until it expires.",
    );
  }

  // Keeps the secrets out of anything this process might spawn. It does not erase them from
  // the kernel's copy of the start-time environment; see the warning above.
  for (const name of envSecretNames) delete env[name];

  const createdDir = options.socketPath ? undefined : await mkdtemp(join(tmpdir(), "agent-mapae-"));
  const socketPath = options.socketPath ?? join(createdDir as string, `agent.${process.pid}.sock`);

  let daemon: MapaeAgentDaemon;
  try {
    daemon = await startMapaeAgentDaemon({
      socketPath,
      token,
      totpSeeds,
      agentPrivateKey,
      serverUrl,
    });
  } catch (err) {
    if (createdDir) await rm(createdDir, { recursive: true, force: true });
    throw err;
  }

  return {
    daemon,
    exportLines: formatAgentExportLines(socketPath, process.pid),
    warnings,
    async close() {
      await daemon.close();
      if (createdDir) await rm(createdDir, { recursive: true, force: true });
    },
  };
}
