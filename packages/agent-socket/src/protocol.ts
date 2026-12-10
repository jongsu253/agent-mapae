export {
  AGENT_SIGNATURE_PREFIX,
  buildAgentSignaturePayload,
  formatAgentPublicKey,
  isValidSignatureContext,
  parseAgentPublicKey,
  verifyAgentSignature,
  verifyMapaePossession,
} from "@agent-mapae/core";

/** Environment variable that carries the daemon's Unix socket path to agent-side processes. */
export const MAPAE_SOCK_ENV = "MAPAE_SOCK";

/** Default upper bound for one framed request or response line, in bytes. */
export const DEFAULT_MAX_MESSAGE_BYTES = 64 * 1024;

/** Upper bound for the decoded `data` of a `sign` request, in bytes. */
export const MAX_SIGN_DATA_BYTES = 16 * 1024;

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

export type AgentSocketOp = "whoami" | "present" | "totp" | "sign" | "public_key";

export const AGENT_SOCKET_OPS: readonly AgentSocketOp[] = [
  "whoami",
  "present",
  "totp",
  "sign",
  "public_key",
];

export type AgentSocketErrorCode =
  | "bad_request"
  | "unknown_op"
  | "message_too_large"
  | "too_many_connections"
  | "unusable"
  | "not_configured"
  | "not_found"
  | "internal";

export type AgentSocketRequest =
  | { readonly id?: string | number; readonly op: "whoami" }
  | { readonly id?: string | number; readonly op: "present" }
  | { readonly id?: string | number; readonly op: "public_key" }
  | { readonly id?: string | number; readonly op: "totp"; readonly service: string }
  | {
      readonly id?: string | number;
      readonly op: "sign";
      readonly context: string;
      /** base64url-encoded bytes to sign */
      readonly data: string;
    };

export type AgentSocketResponse =
  | { readonly id: string | number | null; readonly ok: true; readonly result: unknown }
  | {
      readonly id: string | number | null;
      readonly ok: false;
      readonly error: { readonly code: AgentSocketErrorCode; readonly message: string };
    };

export interface AgentWhoami {
  readonly mapaeId: unknown;
  readonly version: unknown;
  readonly agentId: unknown;
  readonly name: unknown;
  readonly issuer: unknown;
  readonly sponsor: unknown;
  readonly status: "active" | "expired";
  readonly usable: boolean;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
  readonly capabilities: unknown;
  /** Agent public key in `ed25519:<x>` form, when the daemon holds the agent private key. */
  readonly publicKey?: string;
}

export interface AgentPresentation {
  readonly token: string;
  readonly mapaeId: string;
  readonly version: number;
  readonly expiresAt?: string;
}

export interface AgentTotp {
  readonly service: string;
  readonly code: string;
  readonly expiresInSeconds: number;
}

export interface AgentSignature {
  readonly alg: "EdDSA";
  readonly context: string;
  readonly publicKey: string;
  /** base64url-encoded Ed25519 signature over the domain-separated payload */
  readonly signature: string;
}

export interface AgentPublicKey {
  readonly alg: "EdDSA";
  readonly publicKey: string;
}

export function decodeSignData(data: string): Buffer {
  if (!BASE64URL_PATTERN.test(data)) {
    throw new Error("data must be base64url-encoded");
  }
  return Buffer.from(data, "base64url");
}
