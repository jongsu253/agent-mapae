import { readFile } from "node:fs/promises";
import { verifyMapaeToken, type JwksDocument, type VerifyMapaeResult } from "@agent-mapae/core";
import { generateTotp, parseOtpAuthUri } from "@agent-mapae/provider-auth";

export interface WhoamiSummary {
  readonly mapaeId: unknown;
  readonly agentId: unknown;
  readonly version: unknown;
  readonly name: unknown;
  readonly issuer: unknown;
  readonly sponsor: unknown;
  readonly capabilities: unknown;
  readonly issuedAt?: string;
  readonly expiresAt?: string;
}

export function runWhoami(token: string): WhoamiSummary {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    throw new Error("Invalid Mapae token format (expected 3 JWS segments)");
  }

  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;

  return {
    mapaeId: claims.jti,
    agentId: claims.sub,
    version: claims.ver,
    name: claims.name,
    issuer: claims.iss,
    sponsor: claims.sponsorSnapshot,
    capabilities: claims.capabilitiesSnapshot,
    issuedAt:
      typeof claims.iat === "number" ? new Date(claims.iat * 1000).toISOString() : undefined,
    expiresAt:
      typeof claims.exp === "number" ? new Date(claims.exp * 1000).toISOString() : undefined,
  };
}

export async function loadJwks(source: string): Promise<JwksDocument> {
  if (source.startsWith("http://") || source.startsWith("https://")) {
    const res = await fetch(source);
    if (!res.ok) {
      throw new Error(`Failed to fetch JWKS from ${source}: ${res.status} ${res.statusText}`);
    }
    return (await res.json()) as JwksDocument;
  }

  const raw = await readFile(source, "utf8");
  return JSON.parse(raw) as JwksDocument;
}

export async function runVerify(options: {
  readonly token: string;
  readonly jwksSource: string;
  readonly expectedIssuer?: string;
  readonly now?: Date;
}): Promise<VerifyMapaeResult> {
  const jwks = await loadJwks(options.jwksSource);
  return verifyMapaeToken(options.token, {
    jwks,
    expectedIssuer: options.expectedIssuer,
    now: options.now,
  });
}

export function runOtp(options: {
  readonly service: string;
  readonly token?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly envVarName?: string;
  readonly timestampMs?: number;
}): { readonly service: string; readonly code: string; readonly expiresInSeconds: number } {
  const env = options.env ?? process.env;
  const token = options.token ?? env.MAPAE_TOKEN;
  if (token) {
    const summary = runWhoami(token);
    const nowMs = options.timestampMs ?? Date.now();
    if (summary.expiresAt && Date.parse(summary.expiresAt) <= nowMs) {
      throw new Error("Mapae token is expired; refusing to generate TOTP code");
    }
  }

  const envKey =
    options.envVarName ??
    `MAPAE_TOTP_SEED_${options.service.toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`;

  const rawSeed = env[envKey];
  if (!rawSeed) {
    throw new Error(`Missing ${envKey} environment variable for ${options.service}`);
  }

  const otp = rawSeed.startsWith("otpauth://")
    ? (() => {
        const parsed = parseOtpAuthUri(rawSeed);
        return generateTotp(parsed.secret, {
          timestampMs: options.timestampMs,
          digits: parsed.digits,
          periodSeconds: parsed.periodSeconds,
          algorithm: parsed.algorithm,
        });
      })()
    : generateTotp(rawSeed, { timestampMs: options.timestampMs });

  return {
    service: options.service,
    code: otp.code,
    expiresInSeconds: otp.expiresInSeconds,
  };
}
