import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  A2A_AGENT_CARD_PATH,
  A2A_LEGACY_AGENT_CARD_PATH,
  InvalidTransitionError,
  MapaeControlPlane,
  agentPublicKeyToJwk,
  buildMapaeAgentCard,
  isMapaeUsable,
  type CapabilityKind,
  type IssueMapaeRequest,
  type LifecycleActionOptions,
  type MapaeAgentCardBase,
  type MapaeRecord,
  type ProviderRegistry,
  type ReissueMapaeOptions,
  type SigningAlgorithm,
  type VerifyOptions,
} from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

const VALID_CAPABILITIES = new Set<CapabilityKind>([
  "email",
  "phone",
  "auth",
  "wallet",
  "verification",
]);

/** Enables public A2A Agent Card routes; without it the server serves no cards. */
export interface MapaeAgentCardServerOptions {
  /** Serve this Mapae's card at `/.well-known/agent-card.json` and `/.well-known/agent.json`. */
  readonly wellKnownMapaeId?: string;
  /** Supplies the A2A fields (interfaces, skills, ...) for a record; defaults to an identity-only card. */
  readonly resolveCardBase?: (record: MapaeRecord) => MapaeAgentCardBase;
  /**
   * Upper bound for `Cache-Control: max-age`; never exceeds the Mapae's remaining lifetime.
   * Caches may serve a card this long after a suspend or revoke. Defaults to 60.
   */
  readonly maxAgeSeconds?: number;
}

export interface MapaeHttpServerOptions {
  readonly issuer?: string;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly providers?: ProviderRegistry;
  readonly controlPlane?: MapaeControlPlane;
  /** Full management access, including global audit reads. */
  readonly apiKey?: string;
  /** One distinct management key per sponsor organization. */
  readonly organizationApiKeys?: Readonly<Record<string, string>>;
  readonly maxBodyBytes?: number;
  readonly maxWalletBudgetUsd?: number;
  readonly agentCards?: MapaeAgentCardServerOptions;
}

class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function readJsonBody<T>(req: IncomingMessage, maxBodyBytes: number): Promise<T> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    totalBytes += buf.length;
    if (totalBytes > maxBodyBytes) {
      throw new HttpError(413, `Request body exceeds ${maxBodyBytes} bytes`);
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {} as T;
  }
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Invalid JSON request body");
  }
  if (!isJsonObject(body)) {
    throw new HttpError(400, "Request body must be a JSON object");
  }
  return body as T;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

/**
 * Identity-only card: the reference server hosts no A2A endpoint, so `supportedInterfaces` is empty
 * unless `resolveCardBase` supplies the agent's real interfaces and skills.
 */
function defaultCardBase(record: MapaeRecord): MapaeAgentCardBase {
  return {
    name: record.identity.name,
    description: `${record.identity.name}: agent carrying a Mapae sponsored by ${record.identity.sponsor.organizationId}.`,
    supportedInterfaces: [],
    version: String(record.version),
    capabilities: {},
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [],
  };
}

function sendAgentCard(
  req: IncomingMessage,
  res: ServerResponse,
  card: unknown,
  maxAgeSeconds: number,
): void {
  const payload = JSON.stringify(card);
  const etag = `"${createHash("sha256").update(payload).digest("base64url").slice(0, 27)}"`;
  const headers = {
    "Cache-Control": `public, max-age=${maxAgeSeconds}`,
    ETag: etag,
  };
  if (req.headers["if-none-match"] === etag) {
    res.writeHead(304, headers);
    res.end();
    return;
  }
  res.writeHead(200, {
    ...headers,
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function decodePathSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    throw new HttpError(400, "Invalid percent-encoding in path");
  }
}

function isNonBlank(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

// Clients can trim header whitespace, turning a padded key into another principal's key.
function isApiKey(value: unknown): value is string {
  return isNonBlank(value) && value === value.trim();
}

function validateOrganizationApiKeys(
  value: unknown,
  adminKey?: string,
): asserts value is Readonly<Record<string, string>> {
  if (!isJsonObject(value) || Object.keys(value).length === 0) {
    throw new Error("MAPAE_ORG_API_KEYS must be a non-empty JSON object");
  }
  const seen = new Set(adminKey === undefined ? [] : [adminKey]);
  for (const [organizationId, key] of Object.entries(value)) {
    if (!isNonBlank(organizationId) || !isApiKey(key)) {
      throw new Error(
        "MAPAE_ORG_API_KEYS requires non-empty organization IDs and keys without surrounding whitespace",
      );
    }
    if (seen.has(key)) {
      throw new Error("MAPAE_ORG_API_KEYS and MAPAE_API_KEY must use distinct keys");
    }
    seen.add(key);
  }
}

export function parseOrganizationApiKeys(
  value: string | undefined,
): Readonly<Record<string, string>> | undefined {
  if (value === undefined) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error("MAPAE_ORG_API_KEYS must be valid JSON");
  }
  validateOrganizationApiKeys(parsed);
  return parsed;
}

function keyDigest(key: string): Buffer {
  return createHash("sha256").update(key).digest();
}

function createManagementAuth({ apiKey, organizationApiKeys }: MapaeHttpServerOptions) {
  if (apiKey !== undefined && !isApiKey(apiKey)) {
    throw new Error("MAPAE_API_KEY must be a non-empty string without surrounding whitespace");
  }
  if (organizationApiKeys !== undefined) validateOrganizationApiKeys(organizationApiKeys, apiKey);
  const keys: { organizationId?: string; digest: Buffer }[] = [];
  if (apiKey !== undefined) keys.push({ digest: keyDigest(apiKey) });
  for (const [organizationId, key] of Object.entries(organizationApiKeys ?? {})) {
    keys.push({ organizationId, digest: keyDigest(key) });
  }

  // Only local mode and the global administrator have unrestricted access.
  return (req: IncomingMessage): string | undefined => {
    if (keys.length === 0) return undefined;
    const header = req.headers.authorization;
    if (!header?.startsWith("Bearer ")) throw new HttpError(401, "Unauthorized");
    const provided = keyDigest(header.slice("Bearer ".length));
    // Compare fixed-size digests and scan every key regardless of the match position.
    let match;
    for (const key of keys) {
      if (timingSafeEqual(provided, key.digest)) match = key;
    }
    if (!match) throw new HttpError(401, "Unauthorized");
    return match.organizationId;
  };
}

function validateString(value: unknown, fieldName: string): asserts value is string {
  if (!isNonBlank(value)) {
    throw new HttpError(400, `${fieldName} must be a non-empty string`);
  }
}

function validateTtlSeconds(ttlSeconds: unknown): void {
  if (ttlSeconds === undefined) return;
  if (
    typeof ttlSeconds !== "number" ||
    !Number.isInteger(ttlSeconds) ||
    ttlSeconds <= 0 ||
    ttlSeconds > 31_536_000
  ) {
    throw new HttpError(400, "ttlSeconds must be an integer between 1 and 31536000");
  }
}

function validateCapabilityList(capabilities: unknown, fieldName: string): void {
  if (capabilities === undefined) return;
  if (
    !Array.isArray(capabilities) ||
    capabilities.some((c) => !VALID_CAPABILITIES.has(c as CapabilityKind))
  ) {
    throw new HttpError(400, `${fieldName} must be an array of valid capability kinds`);
  }
}

function validateCapabilityConfigs(
  capabilityConfigs: IssueMapaeRequest["capabilityConfigs"],
  maxWalletBudgetUsd: number,
): void {
  if (capabilityConfigs === undefined) return;
  if (!isJsonObject(capabilityConfigs) || !Object.values(capabilityConfigs).every(isJsonObject)) {
    throw new HttpError(400, "capabilityConfigs must map capability kinds to objects");
  }
  const budget = capabilityConfigs.wallet?.budgetUsd;
  if (budget === undefined) return;
  if (
    typeof budget !== "number" ||
    !Number.isFinite(budget) ||
    budget <= 0 ||
    budget > maxWalletBudgetUsd
  ) {
    throw new HttpError(400, `wallet.budgetUsd must be between 0 and ${maxWalletBudgetUsd}`);
  }
}

function validateIssueRequest(
  body: Partial<IssueMapaeRequest>,
  maxWalletBudgetUsd: number,
): asserts body is IssueMapaeRequest {
  validateString(body.name, "name");
  validateString(body.actorId, "actorId");
  if (body.agentId !== undefined) validateString(body.agentId, "agentId");
  if (!isJsonObject(body.sponsor)) {
    throw new HttpError(400, "sponsor must be an object");
  }
  validateString(body.sponsor.organizationId, "sponsor.organizationId");
  validateString(body.sponsor.sponsorId, "sponsor.sponsorId");
  if (body.sponsor.domain !== undefined) validateString(body.sponsor.domain, "sponsor.domain");
  if (body.publicKey !== undefined) {
    validateString(body.publicKey, "publicKey");
    try {
      agentPublicKeyToJwk(body.publicKey);
    } catch {
      throw new HttpError(400, "publicKey must have the form ed25519:<base64url x>");
    }
  }
  validateTtlSeconds(body.ttlSeconds);
  validateCapabilityList(body.capabilities, "capabilities");
  validateCapabilityConfigs(body.capabilityConfigs, maxWalletBudgetUsd);
}

function validateReissueRequest(
  body: Partial<ReissueMapaeOptions>,
  maxWalletBudgetUsd: number,
): asserts body is ReissueMapaeOptions {
  validateString(body.actorId, "actorId");
  validateTtlSeconds(body.ttlSeconds);
  validateCapabilityList(body.replaceCapabilities, "replaceCapabilities");
  validateCapabilityConfigs(body.capabilityConfigs, maxWalletBudgetUsd);
}

export function createMapaeHttpServer(options: MapaeHttpServerOptions = {}): {
  readonly server: Server;
  readonly controlPlane: MapaeControlPlane;
} {
  const authenticate = createManagementAuth(options);
  const issuer = options.issuer ?? "https://mapae.example.org";
  const signingAlgorithm = options.signingAlgorithm ?? "EdDSA";
  const maxBodyBytes = options.maxBodyBytes ?? 65_536;
  const maxWalletBudgetUsd = options.maxWalletBudgetUsd ?? 1000;
  const providers = options.providers ?? createMockProviderRegistry();
  const controlPlane =
    options.controlPlane ??
    new MapaeControlPlane({
      issuer,
      signingAlgorithm,
      providers,
    });

  const cardOptions = options.agentCards;
  const resolveCardBase = cardOptions?.resolveCardBase ?? defaultCardBase;
  const cardMaxAgeSeconds = cardOptions?.maxAgeSeconds ?? 60;

  const serveAgentCard = (req: IncomingMessage, res: ServerResponse, mapaeId: string): void => {
    const record = controlPlane.getMapae(mapaeId);
    const now = new Date();
    // A suspended, revoked, rotating, or expired Mapae has no card; the 404 matches an unknown id.
    if (!record || !isMapaeUsable(record, now)) {
      throw new HttpError(404, "Agent card not found");
    }
    const algorithms = [...new Set(controlPlane.getJwks().keys.map((k) => k.alg))];
    const card = buildMapaeAgentCard(record, resolveCardBase(record), {
      issuer,
      algorithms,
      now,
    });
    const secondsLeft = record.expiresAt
      ? Math.max(0, Math.floor((Date.parse(record.expiresAt) - now.getTime()) / 1000))
      : cardMaxAgeSeconds;
    sendAgentCard(req, res, card, Math.min(cardMaxAgeSeconds, secondsLeft));
  };

  const activeProviders = {
    email: providers.get("email")?.providerId ?? "none",
    phone: providers.get("phone")?.providerId ?? "none",
    auth: providers.get("auth")?.providerId ?? "none",
    wallet: providers.get("wallet")?.providerId ?? "none",
    verification: providers.get("verification")?.providerId ?? "none",
  };

  const server = createServer(async (req, res) => {
    try {
      const method = req.method ?? "GET";
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const pathname = parsedUrl.pathname;

      if (method === "GET" && pathname === "/health") {
        if (!controlPlane.available) {
          sendJson(res, 503, { status: "unavailable" });
          return;
        }
        sendJson(res, 200, {
          status: "ok",
          issuer,
          signingAlgorithm: controlPlane.signingAlgorithm,
          providers: activeProviders,
        });
        return;
      }

      if (method === "GET" && pathname === "/.well-known/jwks.json") {
        sendJson(res, 200, controlPlane.getJwks());
        return;
      }

      if (
        method === "GET" &&
        (pathname === A2A_AGENT_CARD_PATH || pathname === A2A_LEGACY_AGENT_CARD_PATH)
      ) {
        if (!cardOptions?.wellKnownMapaeId) {
          throw new HttpError(404, "Agent card not found");
        }
        serveAgentCard(req, res, cardOptions.wellKnownMapaeId);
        return;
      }

      const cardMatch = pathname.match(/^\/a2a\/([^/]+)\/\.well-known\/agent(?:-card)?\.json$/);
      if (method === "GET" && cardMatch && cardOptions) {
        serveAgentCard(req, res, decodePathSegment(cardMatch[1]));
        return;
      }

      if (method === "POST" && pathname === "/v1/verify") {
        const body = await readJsonBody<VerifyOptions & { token?: string }>(req, maxBodyBytes);
        validateString(body.token, "token");
        if (body.expectedIssuer !== undefined) {
          validateString(body.expectedIssuer, "expectedIssuer");
        }
        if (body.checkRevocation !== undefined && typeof body.checkRevocation !== "boolean") {
          throw new HttpError(400, "checkRevocation must be a boolean");
        }
        const result = await controlPlane.verify(body.token, {
          expectedIssuer: body.expectedIssuer,
          checkRevocation: body.checkRevocation,
        });
        sendJson(res, 200, result);
        return;
      }

      const organizationId = authenticate(req);
      const requireAccessibleMapae = (mapaeId: string): MapaeRecord => {
        const record = controlPlane.getMapae(mapaeId);
        if (
          organizationId !== undefined &&
          record?.identity.sponsor.organizationId !== organizationId
        ) {
          throw new HttpError(404, "Mapae not found");
        }
        if (!record) throw new HttpError(404, `Mapae not found: ${mapaeId}`);
        return record;
      };

      if (method === "POST" && pathname === "/v1/mapae") {
        const body = await readJsonBody<Partial<IssueMapaeRequest>>(req, maxBodyBytes);
        validateIssueRequest(body, maxWalletBudgetUsd);
        if (organizationId !== undefined && body.sponsor.organizationId !== organizationId) {
          throw new HttpError(403, "Forbidden");
        }
        const result = await controlPlane.issue(body);
        sendJson(res, 201, result);
        return;
      }

      if (method === "GET" && pathname === "/v1/audit") {
        const mapaeId = parsedUrl.searchParams.get("mapaeId") ?? undefined;
        if (organizationId !== undefined) {
          if (!mapaeId) throw new HttpError(403, "Organization audit requires mapaeId");
          requireAccessibleMapae(mapaeId);
        }
        sendJson(res, 200, { events: controlPlane.getAuditLog(mapaeId) });
        return;
      }

      const idMatch = pathname.match(
        /^\/v1\/mapae\/([^/]+)(?:\/(reissue|suspend|resume|revoke|retry-revocation))?$/,
      );
      if (idMatch) {
        const mapaeId = decodePathSegment(idMatch[1]);
        const action = idMatch[2];

        if (method === "GET" && !action) {
          sendJson(res, 200, requireAccessibleMapae(mapaeId));
          return;
        }

        if (organizationId !== undefined) requireAccessibleMapae(mapaeId);

        if (method === "POST" && action === "reissue") {
          const body = await readJsonBody<Partial<ReissueMapaeOptions>>(req, maxBodyBytes);
          validateReissueRequest(body, maxWalletBudgetUsd);
          const result = await controlPlane.reissue(mapaeId, body);
          sendJson(res, 200, result);
          return;
        }

        if (
          method === "POST" &&
          (action === "suspend" ||
            action === "resume" ||
            action === "revoke" ||
            action === "retry-revocation")
        ) {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req, maxBodyBytes);
          validateString(body.actorId, "actorId");
          if (body.reason !== undefined && typeof body.reason !== "string") {
            throw new HttpError(400, "reason must be a string");
          }
          const operation = action === "retry-revocation" ? "retryFailedRevocations" : action;
          const result = await controlPlane[operation](mapaeId, {
            actorId: body.actorId,
            reason: body.reason,
          });
          sendJson(res, 200, result);
          return;
        }
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, { error: err.message });
        return;
      }
      if (err instanceof InvalidTransitionError) {
        sendJson(res, 409, { error: err.message });
        return;
      }
      if (err instanceof Error && err.message.startsWith("Mapae not found:")) {
        sendJson(res, 404, { error: err.message });
        return;
      }
      sendJson(res, 500, { error: "Internal server error" });
    }
  });

  return { server, controlPlane };
}
