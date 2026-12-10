import { connect } from "node:net";
import {
  DEFAULT_MAX_MESSAGE_BYTES,
  type AgentPresentation,
  type AgentPublicKey,
  type AgentSignature,
  type AgentSocketErrorCode,
  type AgentSocketRequest,
  type AgentSocketResponse,
  type AgentTotp,
  type AgentWhoami,
} from "./protocol.js";

export class MapaeSocketError extends Error {
  constructor(
    readonly code: AgentSocketErrorCode | "transport",
    message: string,
  ) {
    super(message);
    this.name = "MapaeSocketError";
  }
}

export interface MapaeSocketClientOptions {
  readonly socketPath: string;
  /** Per-request timeout in milliseconds (default 5s). */
  readonly timeoutMs?: number;
  readonly maxMessageBytes?: number;
}

export interface MapaeSocketClient {
  readonly socketPath: string;
  whoami(): Promise<AgentWhoami>;
  present(): Promise<AgentPresentation>;
  totp(service: string): Promise<AgentTotp>;
  /** Signs `data` under a domain-separated `context` label with the agent's private key. */
  sign(context: string, data: Uint8Array | string): Promise<AgentSignature>;
  publicKey(): Promise<AgentPublicKey>;
}

/** Sends one request over a fresh connection and resolves with the daemon's response. */
export function sendAgentSocketRequest(
  options: MapaeSocketClientOptions,
  request: AgentSocketRequest,
): Promise<AgentSocketResponse> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maxMessageBytes = options.maxMessageBytes ?? DEFAULT_MAX_MESSAGE_BYTES;

  return new Promise((resolve, reject) => {
    const socket = connect(options.socketPath);
    let buffered: Buffer = Buffer.alloc(0);
    let settled = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      fn();
    };

    socket.setTimeout(timeoutMs, () =>
      finish(() => reject(new MapaeSocketError("transport", "Mapae agent socket timed out"))),
    );
    socket.once("connect", () => socket.write(`${JSON.stringify(request)}\n`));
    socket.on("error", (err) =>
      finish(() =>
        reject(
          new MapaeSocketError(
            "transport",
            `Cannot reach Mapae agent socket at ${options.socketPath}: ${err.message}`,
          ),
        ),
      ),
    );
    socket.on("data", (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      const newline = buffered.indexOf(0x0a);
      if (newline === -1) {
        if (buffered.length > maxMessageBytes) {
          finish(() =>
            reject(new MapaeSocketError("transport", "Mapae agent response is too large")),
          );
        }
        return;
      }
      const line = buffered.subarray(0, newline).toString("utf8");
      finish(() => {
        try {
          resolve(JSON.parse(line) as AgentSocketResponse);
        } catch {
          reject(new MapaeSocketError("transport", "Malformed response from Mapae agent socket"));
        }
      });
    });
    socket.on("end", () =>
      finish(() =>
        reject(new MapaeSocketError("transport", "Mapae agent socket closed without a response")),
      ),
    );
  });
}

/** Creates a client for the Mapae agent daemon listening on `socketPath` (usually `MAPAE_SOCK`). */
export function createMapaeSocketClient(options: MapaeSocketClientOptions): MapaeSocketClient {
  let nextId = 1;

  async function call<T>(request: AgentSocketRequest): Promise<T> {
    const res = await sendAgentSocketRequest(options, { ...request, id: nextId++ });
    if (!res.ok) {
      throw new MapaeSocketError(res.error.code, res.error.message);
    }
    return res.result as T;
  }

  return {
    socketPath: options.socketPath,
    whoami: () => call<AgentWhoami>({ op: "whoami" }),
    present: () => call<AgentPresentation>({ op: "present" }),
    totp: (service) => call<AgentTotp>({ op: "totp", service }),
    sign: (context, data) =>
      call<AgentSignature>({
        op: "sign",
        context,
        data: (typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data)).toString(
          "base64url",
        ),
      }),
    publicKey: () => call<AgentPublicKey>({ op: "public_key" }),
  };
}
