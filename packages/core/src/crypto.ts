import {
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import type { CapabilityBinding, CapabilityKind, Sponsor } from "./types.js";

export type SigningAlgorithm = "EdDSA" | "ML-DSA-65";

export interface Ed25519PublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
  readonly kid: string;
  readonly use: "sig";
  readonly alg: "EdDSA";
}

export interface MlDsa65PublicJwk {
  readonly kty: "AKP";
  readonly alg: "ML-DSA-65";
  readonly pub: string;
  readonly kid: string;
  readonly use: "sig";
}

export type PublicJwk = Ed25519PublicJwk | MlDsa65PublicJwk;

export interface JwksDocument {
  readonly keys: readonly PublicJwk[];
}

export interface SigningKeyPair {
  readonly kid: string;
  readonly alg: SigningAlgorithm;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly publicJwk: PublicJwk;
  readonly createdAt: string;
  readonly retiredAt?: string;
}

/** Agent public key as a JWK, carried in the token's `cnf` claim (RFC 7800). */
export interface AgentPublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
}

const AGENT_PUBLIC_KEY_PATTERN = /^ed25519:([A-Za-z0-9_-]{43})$/;

/** Formats an Ed25519 public key in the `ed25519:<x>` form `IssueMapaeRequest.publicKey` accepts. */
export function formatAgentPublicKey(publicKey: KeyObject): string {
  if (publicKey.asymmetricKeyType !== "ed25519") {
    throw new Error("Agent key must be Ed25519");
  }
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) {
    throw new Error("Agent public key could not be exported");
  }
  return `ed25519:${jwk.x}`;
}

/** Converts an `ed25519:<x>` agent public key to its JWK; throws when the string is malformed. */
export function agentPublicKeyToJwk(publicKey: string): AgentPublicJwk {
  const match = AGENT_PUBLIC_KEY_PATTERN.exec(publicKey);
  if (!match) {
    throw new Error("Agent public key must have the form ed25519:<base64url x>");
  }
  return { kty: "OKP", crv: "Ed25519", x: match[1] };
}

/** Parses an `ed25519:<x>` agent public key string into a KeyObject. */
export function parseAgentPublicKey(publicKey: string): KeyObject {
  return createPublicKey({ key: { ...agentPublicKeyToJwk(publicKey) }, format: "jwk" });
}

/**
 * The agent key the issuer bound into a token (`ed25519:<x>`), or `undefined` when the Mapae has none.
 * Read it only from claims returned by a successful verification.
 */
export function boundAgentPublicKey(claims: MapaeTokenClaims): string | undefined {
  return claims.cnf ? `ed25519:${claims.cnf.jwk.x}` : undefined;
}

export interface MapaeTokenClaims {
  readonly iss: string;
  readonly sub: string;
  readonly jti: string;
  readonly ver: number;
  readonly iat: number;
  readonly exp: number;
  readonly name: string;
  readonly sponsorSnapshot: Sponsor;
  readonly capabilitiesSnapshot: Readonly<Partial<Record<CapabilityKind, CapabilityBinding>>>;
  /** Confirmation key (RFC 7800): the agent's own public key, present when the agent supplied one. */
  readonly cnf?: { readonly jwk: AgentPublicJwk };
}

export interface VerifyMapaeOptions {
  readonly jwks: JwksDocument;
  readonly expectedIssuer?: string;
  readonly now?: Date;
  readonly isRevoked?: (mapaeId: string, version: number) => boolean | Promise<boolean>;
}

export type VerifyMapaeResult =
  | { readonly valid: true; readonly claims: MapaeTokenClaims; readonly kid: string }
  | {
      readonly valid: false;
      readonly reason:
        | "malformed"
        | "unsupported_alg"
        | "unknown_kid"
        | "invalid_signature"
        | "expired"
        | "issuer_mismatch"
        | "revoked";
      readonly detail?: string;
    };

function encodeBase64Url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function decodeBase64Url(input: string): Buffer {
  return Buffer.from(input, "base64url");
}

function isAgentPublicJwk(value: unknown): value is AgentPublicJwk {
  const jwk = value as Partial<AgentPublicJwk> | null;
  return (
    typeof jwk === "object" &&
    jwk !== null &&
    jwk.kty === "OKP" &&
    jwk.crv === "Ed25519" &&
    typeof jwk.x === "string" &&
    AGENT_PUBLIC_KEY_PATTERN.test(`ed25519:${jwk.x}`)
  );
}

function isSupportedAlgorithm(alg: unknown): alg is SigningAlgorithm {
  return alg === "EdDSA" || alg === "ML-DSA-65";
}

/**
 * Generates an Ed25519 or ML-DSA-65 key pair suitable for signing Mapae tokens and exporting as JWKS.
 */
export function generateSigningKeyPair(
  kid: string = `key_${randomUUID().slice(0, 8)}`,
  now: Date = new Date(),
  alg: SigningAlgorithm = "EdDSA",
): SigningKeyPair {
  if (alg === "ML-DSA-65") {
    const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65");
    const exported = publicKey.export({ format: "jwk" }) as { pub?: string };
    if (!exported.pub) {
      throw new Error("Failed to export ML-DSA-65 public JWK");
    }

    return {
      kid,
      alg,
      publicKey,
      privateKey,
      publicJwk: {
        kty: "AKP",
        alg: "ML-DSA-65",
        pub: exported.pub,
        kid,
        use: "sig",
      },
      createdAt: now.toISOString(),
    };
  }

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const exported = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!exported.x) {
    throw new Error("Failed to export Ed25519 public JWK");
  }

  return {
    kid,
    alg,
    publicKey,
    privateKey,
    publicJwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: exported.x,
      kid,
      use: "sig",
      alg: "EdDSA",
    },
    createdAt: now.toISOString(),
  };
}

export function exportJwks(keys: readonly SigningKeyPair[]): JwksDocument {
  return {
    keys: keys.map((k) => k.publicJwk),
  };
}

export function signMapaeToken(claims: MapaeTokenClaims, signingKey: SigningKeyPair): string {
  const header = {
    alg: signingKey.alg,
    typ: "mapae+jwt",
    kid: signingKey.kid,
  };
  const encodedHeader = encodeBase64Url(JSON.stringify(header));
  const encodedPayload = encodeBase64Url(JSON.stringify(claims));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = sign(null, Buffer.from(signingInput, "utf8"), signingKey.privateKey);
  return `${signingInput}.${encodeBase64Url(signature)}`;
}

export async function verifyMapaeToken(
  token: string,
  options: VerifyMapaeOptions,
): Promise<VerifyMapaeResult> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return { valid: false, reason: "malformed", detail: "Token must have 3 JWS segments" };
  }

  const [encodedHeader, encodedPayload, encodedSig] = parts;

  let header: { alg?: unknown; kid?: unknown; typ?: unknown } | null;
  let claims: MapaeTokenClaims;
  try {
    header = JSON.parse(decodeBase64Url(encodedHeader).toString("utf8")) as typeof header;
    claims = JSON.parse(decodeBase64Url(encodedPayload).toString("utf8")) as MapaeTokenClaims;
  } catch {
    return { valid: false, reason: "malformed", detail: "Invalid base64url JSON encoding" };
  }

  if (header?.typ !== "mapae+jwt") {
    return {
      valid: false,
      reason: "malformed",
      detail:
        typeof header?.typ === "string" ? `Invalid typ: ${header.typ}` : "Missing or invalid typ",
    };
  }

  if (
    typeof claims?.iss !== "string" ||
    typeof claims?.sub !== "string" ||
    typeof claims?.jti !== "string" ||
    !Number.isFinite(claims?.ver) ||
    !Number.isFinite(claims?.iat) ||
    !Number.isFinite(claims?.exp)
  ) {
    return { valid: false, reason: "malformed", detail: "Missing or invalid required claims" };
  }

  if (
    claims.cnf !== undefined &&
    !isAgentPublicJwk((claims.cnf as { jwk?: unknown } | null)?.jwk)
  ) {
    return { valid: false, reason: "malformed", detail: "Invalid cnf claim" };
  }

  if (!isSupportedAlgorithm(header.alg)) {
    return {
      valid: false,
      reason: "unsupported_alg",
      detail: typeof header.alg === "string" ? header.alg : "Missing or invalid alg",
    };
  }

  if (typeof header.kid !== "string" || header.kid.length === 0) {
    return { valid: false, reason: "unknown_kid", detail: "Missing kid in JWS header" };
  }

  const jwk = options.jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    return { valid: false, reason: "unknown_kid", detail: `Unknown kid: ${header.kid}` };
  }

  if (jwk.alg !== header.alg) {
    return {
      valid: false,
      reason: "unsupported_alg",
      detail: `Algorithm mismatch: token=${header.alg}, jwk=${jwk.alg}`,
    };
  }

  const validJwkShape =
    header.alg === "EdDSA"
      ? jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string" && jwk.x.length > 0
      : jwk.kty === "AKP" && typeof jwk.pub === "string" && jwk.pub.length > 0;
  if (!validJwkShape) {
    return { valid: false, reason: "unsupported_alg", detail: "Malformed JWK for algorithm" };
  }

  let signatureValid = false;
  try {
    const keyInput = (
      jwk.kty === "OKP"
        ? { kty: "OKP", crv: "Ed25519", x: jwk.x }
        : { kty: "AKP", alg: "ML-DSA-65", pub: jwk.pub }
    ) as Parameters<typeof createPublicKey>[0] extends { key: infer K } ? K : never;

    const pubKey = createPublicKey({
      key: keyInput,
      format: "jwk",
    } as Parameters<typeof createPublicKey>[0]);
    const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, "utf8");
    const sigBytes = decodeBase64Url(encodedSig);
    signatureValid = verify(null, signingInput, pubKey, sigBytes);
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    return { valid: false, reason: "invalid_signature" };
  }

  const nowSeconds = Math.floor((options.now ?? new Date()).getTime() / 1000);
  if (typeof claims.exp !== "number" || nowSeconds >= claims.exp) {
    return { valid: false, reason: "expired" };
  }

  if (options.expectedIssuer && claims.iss !== options.expectedIssuer) {
    return {
      valid: false,
      reason: "issuer_mismatch",
      detail: `Expected ${options.expectedIssuer}, got ${claims.iss}`,
    };
  }

  if (options.isRevoked) {
    const revoked = await options.isRevoked(claims.jti, claims.ver);
    if (revoked) {
      return { valid: false, reason: "revoked" };
    }
  }

  return { valid: true, claims, kid: header.kid };
}
