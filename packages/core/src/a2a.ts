import {
  agentPublicKeyToJwk,
  boundAgentPublicKey,
  verifyMapaeToken,
  type JwksDocument,
  type MapaeTokenClaims,
  type SigningAlgorithm,
  type VerifyMapaeOptions,
  type VerifyMapaeResult,
} from "./crypto.js";
import type { FetchLike } from "./http.js";
import { isMapaeUsable } from "./lifecycle.js";
import type { MapaeRecord, Sponsor } from "./types.js";

/** A2A protocol version these types follow (A2A specification v1.0). */
export const A2A_PROTOCOL_VERSION = "1.0";

/** Well-known Agent Card path defined by the A2A v1.0 specification. */
export const A2A_AGENT_CARD_PATH = "/.well-known/agent-card.json";

/** Well-known Agent Card path used by pre-1.0 A2A drafts; served for older clients. */
export const A2A_LEGACY_AGENT_CARD_PATH = "/.well-known/agent.json";

/**
 * Stable, versioned URI of the Mapae A2A extension. A breaking change to the params
 * shape gets a new URI (`...-v2`), as A2A §4.6.3 requires.
 */
export const MAPAE_A2A_EXTENSION_URI =
  "https://github.com/jongsu253/agent-mapae/tree/main/packages/core#a2a-mapae-extension-v1";

export interface A2aAgentInterface {
  readonly url: string;
  readonly protocolBinding: string;
  readonly protocolVersion: string;
  readonly tenant?: string;
}

export interface A2aAgentProvider {
  readonly url: string;
  readonly organization: string;
}

export interface A2aAgentExtension<P = Readonly<Record<string, unknown>>> {
  readonly uri: string;
  readonly description?: string;
  readonly required?: boolean;
  readonly params?: P;
}

export interface A2aAgentCapabilities {
  readonly streaming?: boolean;
  readonly pushNotifications?: boolean;
  readonly extensions?: readonly A2aAgentExtension[];
  readonly extendedAgentCard?: boolean;
}

export interface A2aAgentSkill {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly tags: readonly string[];
  readonly examples?: readonly string[];
  readonly inputModes?: readonly string[];
  readonly outputModes?: readonly string[];
  readonly securityRequirements?: readonly Readonly<Record<string, unknown>>[];
}

/** JSON form of the A2A v1.0 `AgentCard` (camelCase, as served on the wire). */
export interface A2aAgentCard {
  readonly name: string;
  readonly description: string;
  readonly supportedInterfaces: readonly A2aAgentInterface[];
  readonly provider?: A2aAgentProvider;
  readonly version: string;
  readonly documentationUrl?: string;
  readonly capabilities: A2aAgentCapabilities;
  readonly securitySchemes?: Readonly<Record<string, unknown>>;
  readonly securityRequirements?: readonly Readonly<Record<string, unknown>>[];
  readonly defaultInputModes: readonly string[];
  readonly defaultOutputModes: readonly string[];
  readonly skills: readonly A2aAgentSkill[];
  readonly signatures?: readonly Readonly<Record<string, unknown>>[];
  readonly iconUrl?: string;
}

/** Caller-supplied A2A fields; `signatures` is excluded because the builder changes the card content. */
export type MapaeAgentCardBase = Omit<A2aAgentCard, "capabilities" | "signatures"> & {
  readonly capabilities?: A2aAgentCapabilities;
};

/**
 * Non-secret Mapae identity published in the extension params.
 * Never carries the token, capability bindings, or provider metadata.
 */
export type MapaeAgentCardParams = {
  readonly issuer: string;
  readonly jwksUri: string;
  readonly mapaeId: string;
  readonly agentId: string;
  readonly version: number;
  readonly sponsor: Sponsor;
  readonly algorithms: readonly SigningAlgorithm[];
  readonly expiresAt?: string;
  /** Agent key the issuer bound into the token (`cnf`); absent when the Mapae has no key binding. */
  readonly publicKey?: string;
  readonly tokenType: "mapae+jwt";
  readonly presentation: { readonly header: "Authorization"; readonly scheme: "Mapae" };
};

export type MapaeAgentCardExtension = A2aAgentExtension<MapaeAgentCardParams>;

export interface MapaeAgentCardOptions {
  readonly issuer: string;
  /** Defaults to `<issuer>/.well-known/jwks.json`. */
  readonly jwksUri?: string;
  /** Algorithms the issuer currently signs with (for example the distinct `alg` values of its JWKS). */
  readonly algorithms: readonly SigningAlgorithm[];
  readonly now?: Date;
  /** Marks the extension as required for clients. Defaults to `false`. */
  readonly required?: boolean;
}

function defaultJwksUri(issuer: string): string {
  return `${issuer.replace(/\/+$/, "")}/.well-known/jwks.json`;
}

/**
 * Builds the Mapae A2A extension for a record, or `undefined` when the Mapae is not usable
 * (suspended, revoked, rotating, or expired). The card is a projection of current state, so an
 * unusable Mapae is omitted rather than advertised with a status that caches would keep serving.
 */
export function buildMapaeAgentCardExtension(
  record: MapaeRecord,
  options: MapaeAgentCardOptions,
): MapaeAgentCardExtension | undefined {
  if (!isMapaeUsable(record, options.now ?? new Date())) {
    return undefined;
  }

  const { sponsor } = record.identity;
  const params: MapaeAgentCardParams = {
    issuer: options.issuer,
    jwksUri: options.jwksUri ?? defaultJwksUri(options.issuer),
    mapaeId: record.mapaeId,
    agentId: record.identity.agentId,
    version: record.version,
    sponsor: {
      organizationId: sponsor.organizationId,
      sponsorId: sponsor.sponsorId,
      ...(sponsor.domain === undefined ? {} : { domain: sponsor.domain }),
    },
    algorithms: [...new Set(options.algorithms)],
    ...(record.expiresAt === undefined ? {} : { expiresAt: record.expiresAt }),
    ...(record.identity.publicKey === undefined ? {} : { publicKey: record.identity.publicKey }),
    tokenType: "mapae+jwt",
    presentation: { header: "Authorization", scheme: "Mapae" },
  };

  return {
    uri: MAPAE_A2A_EXTENSION_URI,
    description:
      "Agent carries a Mapae identity credential: verify the presented `Authorization: Mapae <token>` against the issuer's JWKS.",
    required: options.required ?? false,
    params,
  };
}

/**
 * Builds an A2A Agent Card from caller-supplied A2A fields plus the Mapae extension.
 * Any Mapae extension already present in `base` is replaced; it is dropped when the Mapae is not usable.
 */
export function buildMapaeAgentCard(
  record: MapaeRecord,
  base: MapaeAgentCardBase,
  options: MapaeAgentCardOptions,
): A2aAgentCard {
  const { capabilities = {}, ...rest } = base;
  const { extensions: existing = [], ...otherCapabilities } = capabilities;
  const mapaeExtension = buildMapaeAgentCardExtension(record, options);
  const extensions = existing.filter((ext) => ext.uri !== MAPAE_A2A_EXTENSION_URI);
  if (mapaeExtension) {
    extensions.push(mapaeExtension);
  }

  const card: A2aAgentCard = {
    ...rest,
    capabilities: extensions.length > 0 ? { ...otherCapabilities, extensions } : otherCapabilities,
  };
  // Signatures cover the original content and would not match the rebuilt card.
  delete (card as { signatures?: unknown }).signatures;
  return card;
}

export interface VerifyMapaeAgentCardOptions {
  /**
   * Issuers the verifier trusts (required). Identity rests on a third party the verifier chose, so a
   * card naming any other issuer is rejected before any network call; an empty list rejects every card.
   */
  readonly trustedIssuers: readonly string[];
  /** Rejects a Mapae whose token carries no issuer-bound agent key (`cnf`). Defaults to `false`. */
  readonly requireBoundKey?: boolean;
  /**
   * Pre-resolved JWKS of the card's issuer (for example a cached copy); skips the network fetch.
   * It must hold only that issuer's keys: a document merged across issuers lets one issuer sign
   * tokens that verify as another.
   */
  readonly jwks?: JwksDocument;
  readonly fetch?: FetchLike;
  /** Maximum JWKS response size in bytes. Defaults to 65536. */
  readonly maxJwksBytes?: number;
  /** JWKS fetch timeout in milliseconds. Defaults to 5000. */
  readonly timeoutMs?: number;
  /** Allows `http://` JWKS URIs on loopback hosts for local development. Defaults to `false`. */
  readonly allowLoopbackHttp?: boolean;
  readonly now?: Date;
  readonly isRevoked?: VerifyMapaeOptions["isRevoked"];
}

type TokenFailureReason = Extract<VerifyMapaeResult, { valid: false }>["reason"];

export type VerifyMapaeAgentCardResult =
  | {
      readonly valid: true;
      readonly claims: MapaeTokenClaims;
      readonly kid: string;
      readonly params: MapaeAgentCardParams;
    }
  | {
      readonly valid: false;
      readonly reason:
        | "malformed_card"
        | "missing_extension"
        | "untrusted_issuer"
        | "insecure_jwks_uri"
        | "jwks_unavailable"
        | "card_mismatch"
        | "key_not_bound"
        | TokenFailureReason;
      readonly detail?: string;
    };

type Failure = Extract<VerifyMapaeAgentCardResult, { valid: false }>;

const SUPPORTED_ALGORITHMS: ReadonlySet<string> = new Set<SigningAlgorithm>(["EdDSA", "ML-DSA-65"]);
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isAgentPublicKey(value: unknown): boolean {
  if (typeof value !== "string") return false;
  try {
    agentPublicKeyToJwk(value);
    return true;
  } catch {
    return false;
  }
}

function parseCardParams(card: unknown): MapaeAgentCardParams | Failure {
  if (!isRecord(card) || !isRecord(card.capabilities)) {
    return { valid: false, reason: "malformed_card", detail: "Card has no capabilities object" };
  }
  const extensions = card.capabilities.extensions;
  if (extensions !== undefined && !Array.isArray(extensions)) {
    return {
      valid: false,
      reason: "malformed_card",
      detail: "capabilities.extensions is not an array",
    };
  }
  const matches = (extensions ?? []).filter(
    (ext) => isRecord(ext) && ext.uri === MAPAE_A2A_EXTENSION_URI,
  ) as Record<string, unknown>[];
  if (matches.length === 0) {
    return { valid: false, reason: "missing_extension" };
  }
  if (matches.length > 1) {
    return {
      valid: false,
      reason: "malformed_card",
      detail: "Card declares the Mapae extension twice",
    };
  }

  const p = matches[0].params;
  if (
    !isRecord(p) ||
    !isNonEmptyString(p.issuer) ||
    !isNonEmptyString(p.jwksUri) ||
    !isNonEmptyString(p.mapaeId) ||
    !isNonEmptyString(p.agentId) ||
    typeof p.version !== "number" ||
    !Number.isInteger(p.version) ||
    p.version < 1 ||
    !isRecord(p.sponsor) ||
    !isNonEmptyString(p.sponsor.organizationId) ||
    !isNonEmptyString(p.sponsor.sponsorId) ||
    !Array.isArray(p.algorithms) ||
    !p.algorithms.every((alg) => typeof alg === "string" && SUPPORTED_ALGORITHMS.has(alg)) ||
    (p.publicKey !== undefined && !isAgentPublicKey(p.publicKey)) ||
    (p.expiresAt !== undefined && typeof p.expiresAt !== "string")
  ) {
    return { valid: false, reason: "malformed_card", detail: "Invalid Mapae extension params" };
  }
  return p as unknown as MapaeAgentCardParams;
}

function checkJwksUri(params: MapaeAgentCardParams, allowLoopbackHttp: boolean): URL | Failure {
  let jwksUrl: URL;
  let issuerUrl: URL;
  try {
    jwksUrl = new URL(params.jwksUri);
    issuerUrl = new URL(params.issuer);
  } catch {
    return {
      valid: false,
      reason: "malformed_card",
      detail: "issuer and jwksUri must be absolute URLs",
    };
  }

  const loopbackHttp =
    allowLoopbackHttp && jwksUrl.protocol === "http:" && LOOPBACK_HOSTS.has(jwksUrl.hostname);
  if (jwksUrl.protocol !== "https:" && !loopbackHttp) {
    return {
      valid: false,
      reason: "insecure_jwks_uri",
      detail: `JWKS URI must use https: ${jwksUrl.href}`,
    };
  }
  if (jwksUrl.username || jwksUrl.password) {
    return {
      valid: false,
      reason: "insecure_jwks_uri",
      detail: "JWKS URI must not carry credentials",
    };
  }
  // The keys must come from the issuer's own origin and path; otherwise a card could pair a trusted
  // issuer name with an attacker's JWKS (another host, or another tenant on the same host).
  const issuerPath = `${issuerUrl.pathname.replace(/\/+$/, "")}/`;
  if (jwksUrl.origin !== issuerUrl.origin || !jwksUrl.pathname.startsWith(issuerPath)) {
    return {
      valid: false,
      reason: "insecure_jwks_uri",
      detail: `JWKS URI ${jwksUrl.href} is not under issuer ${issuerUrl.href}`,
    };
  }
  return jwksUrl;
}

async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error(`JWKS response exceeds ${maxBytes} bytes`);
  }
  if (!res.body) {
    return "";
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`JWKS response exceeds ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function fetchJwks(
  url: URL,
  options: VerifyMapaeAgentCardOptions,
): Promise<JwksDocument | Failure> {
  const fetchFn = options.fetch ?? globalThis.fetch;
  try {
    const res = await fetchFn(url, {
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
    });
    if (!res.ok) {
      return {
        valid: false,
        reason: "jwks_unavailable",
        detail: `JWKS fetch returned ${res.status}`,
      };
    }
    const doc = JSON.parse(await readBoundedText(res, options.maxJwksBytes ?? 65_536)) as unknown;
    if (!isRecord(doc) || !Array.isArray(doc.keys)) {
      return {
        valid: false,
        reason: "jwks_unavailable",
        detail: "JWKS document has no keys array",
      };
    }
    return doc as unknown as JwksDocument;
  } catch (err) {
    return {
      valid: false,
      reason: "jwks_unavailable",
      detail: err instanceof Error ? err.message : "JWKS fetch failed",
    };
  }
}

/**
 * Verifies a Mapae token a peer presented against the peer's A2A Agent Card: extracts the Mapae
 * extension, rejects issuers outside `trustedIssuers`, resolves the issuer JWKS (HTTPS, same origin as
 * the issuer, bounded size), verifies the token, and checks that its issuer, subject, mapaeId, version,
 * sponsor, expiry, and bound agent key match what the card claims. Read identity from `claims`; the
 * card's other content (name, skills, interfaces) is the agent's own description, not issuer-vouched. A valid result proves the token, not that the peer
 * holds the agent key: check that with a signature over a fresh challenge
 * (`verifyMapaePossession` in `@agent-mapae/agent-socket`).
 */
export async function verifyMapaeAgentCard(
  card: unknown,
  token: string,
  options: VerifyMapaeAgentCardOptions,
): Promise<VerifyMapaeAgentCardResult> {
  const params = parseCardParams(card);
  if ("valid" in params) {
    return params;
  }

  const trustedIssuers = options?.trustedIssuers as readonly string[] | undefined;
  if (!Array.isArray(trustedIssuers)) {
    return { valid: false, reason: "untrusted_issuer", detail: "trustedIssuers is required" };
  }
  if (!trustedIssuers.includes(params.issuer)) {
    return {
      valid: false,
      reason: "untrusted_issuer",
      detail: `Issuer not trusted: ${params.issuer}`,
    };
  }

  const jwksUrl = checkJwksUri(params, options.allowLoopbackHttp ?? false);
  if ("valid" in jwksUrl) {
    return jwksUrl;
  }

  const jwks = options.jwks ?? (await fetchJwks(jwksUrl, options));
  if ("valid" in jwks) {
    return jwks;
  }

  const result = await verifyMapaeToken(token, {
    jwks,
    expectedIssuer: params.issuer,
    now: options.now,
    isRevoked: options.isRevoked,
  });
  if (!result.valid) {
    return result;
  }

  const { claims } = result;
  if (claims.sub !== params.agentId) {
    return {
      valid: false,
      reason: "card_mismatch",
      detail: "Token subject differs from card agentId",
    };
  }
  if (claims.jti !== params.mapaeId) {
    return {
      valid: false,
      reason: "card_mismatch",
      detail: "Token mapaeId differs from card mapaeId",
    };
  }
  if (claims.ver < params.version) {
    return {
      valid: false,
      reason: "card_mismatch",
      detail: `Token version ${claims.ver} is older than card version ${params.version}`,
    };
  }

  const { sponsorSnapshot: sponsor } = claims;
  if (
    sponsor?.organizationId !== params.sponsor.organizationId ||
    sponsor?.sponsorId !== params.sponsor.sponsorId ||
    sponsor?.domain !== params.sponsor.domain
  ) {
    return { valid: false, reason: "card_mismatch", detail: "Card sponsor differs from the token" };
  }
  // A newer token than the card (reissued after the card was fetched) has a later expiry.
  if (
    claims.ver === params.version &&
    params.expiresAt !== undefined &&
    Math.floor(Date.parse(params.expiresAt) / 1000) !== claims.exp
  ) {
    return {
      valid: false,
      reason: "card_mismatch",
      detail: "Card expiresAt differs from the token",
    };
  }

  const boundKey = boundAgentPublicKey(claims);
  if (options.requireBoundKey && !boundKey) {
    return {
      valid: false,
      reason: "key_not_bound",
      detail: "Token carries no issuer-bound agent key",
    };
  }
  if (params.publicKey !== boundKey) {
    return {
      valid: false,
      reason: "card_mismatch",
      detail: "Card publicKey differs from the agent key bound in the token",
    };
  }

  return { valid: true, claims, kid: result.kid, params };
}
