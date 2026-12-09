import {
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import type { CapabilityBinding, CapabilityKind, Sponsor } from "./types.js";

export interface Ed25519PublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
  readonly kid: string;
  readonly use: "sig";
  readonly alg: "EdDSA";
}

export interface JwksDocument {
  readonly keys: readonly Ed25519PublicJwk[];
}

export interface SigningKeyPair {
  readonly kid: string;
  readonly publicKey: KeyObject;
  readonly privateKey: KeyObject;
  readonly publicJwk: Ed25519PublicJwk;
  readonly createdAt: string;
  readonly retiredAt?: string;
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

/**
 * Generates an Ed25519 key pair suitable for signing Mapae tokens and exporting as JWKS.
 */
export function generateSigningKeyPair(
  kid: string = `key_${randomUUID().slice(0, 8)}`,
  now: Date = new Date(),
): SigningKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const exported = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!exported.x) {
    throw new Error("Failed to export Ed25519 public JWK");
  }

  return {
    kid,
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
    alg: "EdDSA",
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

  let header: { alg?: unknown; kid?: unknown; typ?: unknown };
  let claims: MapaeTokenClaims;
  try {
    header = JSON.parse(decodeBase64Url(encodedHeader).toString("utf8")) as {
      alg?: unknown;
      kid?: unknown;
      typ?: unknown;
    };
    claims = JSON.parse(decodeBase64Url(encodedPayload).toString("utf8")) as MapaeTokenClaims;
  } catch {
    return { valid: false, reason: "malformed", detail: "Invalid base64url JSON encoding" };
  }

  if (header.alg !== "EdDSA") {
    return { valid: false, reason: "unsupported_alg", detail: String(header.alg ?? "") };
  }

  if (typeof header.kid !== "string" || header.kid.length === 0) {
    return { valid: false, reason: "unknown_kid", detail: "Missing kid in JWS header" };
  }

  const jwk = options.jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    return { valid: false, reason: "unknown_kid", detail: `Unknown kid: ${header.kid}` };
  }

  let signatureValid = false;
  try {
    const pubKey = createPublicKey({
      key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x },
      format: "jwk",
    });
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
