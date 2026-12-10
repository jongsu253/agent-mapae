import { randomBytes } from "node:crypto";
import { boundAgentPublicKey, type MapaeTokenClaims } from "./crypto.js";
import { verifyMapaePossession } from "./possession.js";
import { mapaeTokenHash, type MapaeProofSigner } from "./request-proof.js";

/** Signature context for peer proofs (signed bytes: `prefix || context || 0x00 || payload`). */
export const MAPAE_PEER_PROOF_CONTEXT = "peer-identity";

/** Default lifetime of a peer challenge, in seconds. */
export const DEFAULT_MAPAE_CHALLENGE_TTL_SECONDS = 120;

/** Default number of challenges a verifier keeps open at once; the oldest is dropped beyond it. */
export const DEFAULT_MAPAE_MAX_PENDING_CHALLENGES = 1024;

/** Upper bound for a peer proof, in bytes. */
export const MAX_MAPAE_PEER_PROOF_BYTES = 8 * 1024;

const SEGMENT_PATTERN = /^[A-Za-z0-9_-]+$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,128}$/;

/** What a verifier sends to the agent it wants to identify. */
export interface MapaePeerChallenge {
  /** Who is asking: the verifier's own agent identifier. The proof is accepted only here. */
  readonly audience: string;
  /** Single-use random value, at least 128 bits, base64url. */
  readonly challenge: string;
  readonly expiresAt: string;
}

/** Claims of a peer proof. */
export interface MapaePeerProofClaims {
  /** The verifier this proof is for. */
  readonly aud: string;
  /** The verifier's challenge. */
  readonly nonce: string;
  /** base64url SHA-256 of the presented Mapae token. */
  readonly ath: string;
}

export type MapaePeerProofFailureReason =
  | "key_not_bound"
  | "proof_required"
  | "invalid_proof"
  | "proof_mismatch"
  | "unknown_challenge";

export type VerifyMapaePeerProofResult =
  | {
      readonly valid: true;
      /** The verified proof, or `null` for a Mapae without a bound agent key. */
      readonly proof: MapaePeerProofClaims | null;
    }
  | {
      readonly valid: false;
      readonly reason: MapaePeerProofFailureReason;
      readonly detail?: string;
    };

export interface MapaePeerVerifier {
  /** Opens a single-use challenge for one agent to answer. */
  challenge(): MapaePeerChallenge;
  /**
   * Checks a presented Mapae's proof. Pass `claims` only from a successful verification of
   * `token`. A challenge is consumed only by a proof that passed every other check.
   */
  verify(input: {
    readonly token: string;
    readonly claims: MapaeTokenClaims;
    readonly proof: string | undefined;
  }): VerifyMapaePeerProofResult;
}

export interface MapaePeerVerifierOptions {
  /** The verifier's own agent identifier; proofs must name it. */
  readonly audience: string;
  /** Reject a Mapae without an issuer-bound agent key (default `false`). */
  readonly requireBoundKey?: boolean;
  /** Challenge lifetime in seconds (default 120). */
  readonly challengeTtlSeconds?: number;
  /** Open challenges kept at once (default 1024); the oldest is dropped beyond it. */
  readonly maxPendingChallenges?: number;
  readonly now?: () => Date;
}

/** Signs the answer to a verifier's challenge: the token, the verifier and the challenge. */
export async function createMapaePeerProof(input: {
  readonly token: string;
  /** The verifier you mean to identify yourself to, as named in its challenge. */
  readonly audience: string;
  readonly challenge: string;
  readonly sign: MapaeProofSigner;
}): Promise<string> {
  if (input.audience.length === 0) {
    throw new Error("audience is required");
  }
  if (!NONCE_PATTERN.test(input.challenge)) {
    throw new Error("challenge must be a base64url value of 22 to 128 characters");
  }
  const claims: MapaePeerProofClaims = {
    aud: input.audience,
    nonce: input.challenge,
    ath: mapaeTokenHash(input.token),
  };
  const payload = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url");
  const { signature } = await input.sign(MAPAE_PEER_PROOF_CONTEXT, Buffer.from(payload, "ascii"));
  return `${payload}.${signature}`;
}

function parsePeerProof(
  proof: string,
): { payload: string; signature: string; claims: MapaePeerProofClaims } | undefined {
  if (proof.length > MAX_MAPAE_PEER_PROOF_BYTES) return undefined;
  const parts = proof.split(".");
  if (parts.length !== 2 || !parts.every((p) => SEGMENT_PATTERN.test(p))) return undefined;
  const [payload, signature] = parts;
  let raw: Partial<Record<keyof MapaePeerProofClaims, unknown>>;
  try {
    raw = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as typeof raw;
  } catch {
    return undefined;
  }
  if (
    typeof raw !== "object" ||
    raw === null ||
    typeof raw.aud !== "string" ||
    typeof raw.ath !== "string" ||
    typeof raw.nonce !== "string" ||
    !NONCE_PATTERN.test(raw.nonce)
  ) {
    return undefined;
  }
  return { payload, signature, claims: { aud: raw.aud, nonce: raw.nonce, ath: raw.ath } };
}

/**
 * Creates an in-process verifier that identifies other agents by challenge: it opens a
 * single-use challenge, and accepts a key-bound Mapae only with a proof, signed by the bound key,
 * that names this verifier, this challenge and the presented token.
 */
export function createMapaePeerVerifier(options: MapaePeerVerifierOptions): MapaePeerVerifier {
  const ttlSeconds = options.challengeTtlSeconds ?? DEFAULT_MAPAE_CHALLENGE_TTL_SECONDS;
  const maxPending = options.maxPendingChallenges ?? DEFAULT_MAPAE_MAX_PENDING_CHALLENGES;
  if (typeof options.audience !== "string" || options.audience.length === 0) {
    throw new TypeError("createMapaePeerVerifier: audience is required");
  }
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new TypeError("createMapaePeerVerifier: challengeTtlSeconds must be positive");
  }
  if (!Number.isInteger(maxPending) || maxPending <= 0) {
    throw new TypeError("createMapaePeerVerifier: maxPendingChallenges must be a positive integer");
  }
  const clock = options.now ?? (() => new Date());
  const nowMs = () => {
    const ms = clock().getTime();
    if (!Number.isFinite(ms)) throw new TypeError("createMapaePeerVerifier: now must be finite");
    return ms;
  };
  // Insertion-ordered, so the first entry is always the oldest open challenge.
  const pending = new Map<string, number>();

  const sweep = (current: number) => {
    for (const [nonce, expiresAt] of pending) {
      if (expiresAt <= current) pending.delete(nonce);
    }
  };

  return {
    challenge() {
      const current = nowMs();
      sweep(current);
      while (pending.size >= maxPending) {
        const oldest = pending.keys().next().value as string;
        pending.delete(oldest);
      }
      const challenge = randomBytes(16).toString("base64url");
      const expiresAt = current + ttlSeconds * 1000;
      pending.set(challenge, expiresAt);
      return {
        audience: options.audience,
        challenge,
        expiresAt: new Date(expiresAt).toISOString(),
      };
    },

    verify(input) {
      if (!boundAgentPublicKey(input.claims)) {
        if (options.requireBoundKey) {
          return { valid: false, reason: "key_not_bound", detail: "Mapae has no bound agent key" };
        }
        return { valid: true, proof: null };
      }
      if (input.proof === undefined || input.proof.length === 0) {
        return {
          valid: false,
          reason: "proof_required",
          detail: "Mapae is bound to an agent key; ask the agent to answer a challenge",
        };
      }
      const parsed = parsePeerProof(input.proof);
      if (!parsed) {
        return { valid: false, reason: "invalid_proof", detail: "Malformed proof" };
      }
      if (
        !verifyMapaePossession({
          claims: input.claims,
          context: MAPAE_PEER_PROOF_CONTEXT,
          data: Buffer.from(parsed.payload, "ascii"),
          signature: parsed.signature,
        })
      ) {
        return {
          valid: false,
          reason: "invalid_proof",
          detail: "Signature does not match the bound key",
        };
      }
      const { claims } = parsed;
      if (claims.aud !== options.audience) {
        return { valid: false, reason: "proof_mismatch", detail: "Proof is for another verifier" };
      }
      if (claims.ath !== mapaeTokenHash(input.token)) {
        return {
          valid: false,
          reason: "proof_mismatch",
          detail: "Proof was made for another token",
        };
      }
      const current = nowMs();
      const expiresAt = pending.get(claims.nonce);
      if (expiresAt === undefined || expiresAt <= current) {
        pending.delete(claims.nonce);
        return {
          valid: false,
          reason: "unknown_challenge",
          detail: "Challenge was not issued here, was already used, or expired",
        };
      }
      pending.delete(claims.nonce);
      return { valid: true, proof: claims };
    },
  };
}
