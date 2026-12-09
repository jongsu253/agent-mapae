import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  InvalidTransitionError,
  MapaeControlPlane,
  type CapabilityKind,
  type IssueMapaeRequest,
  type LifecycleActionOptions,
  type ProviderRegistry,
  type ReissueMapaeOptions,
  type SigningAlgorithm,
} from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

const VALID_CAPABILITIES = new Set<CapabilityKind>([
  "email",
  "phone",
  "auth",
  "wallet",
  "verification",
]);

export interface MapaeHttpServerOptions {
  readonly issuer?: string;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly providers?: ProviderRegistry;
  readonly controlPlane?: MapaeControlPlane;
  readonly apiKey?: string;
  readonly maxBodyBytes?: number;
  readonly maxWalletBudgetUsd?: number;
}

class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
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
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new HttpError(400, "Invalid JSON request body");
  }
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

function isAuthorized(req: IncomingMessage, expectedApiKey: string): boolean {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return false;
  }
  const provided = header.slice("Bearer ".length);
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expectedApiKey, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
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

function validateWalletBudget(
  capabilityConfigs: IssueMapaeRequest["capabilityConfigs"],
  maxWalletBudgetUsd: number,
): void {
  const budget = capabilityConfigs?.wallet?.budgetUsd;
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

function validateIssueRequest(body: Partial<IssueMapaeRequest>, maxWalletBudgetUsd: number): void {
  if (!body.name || !body.sponsor || !body.actorId) {
    throw new HttpError(400, "Missing required fields: name, sponsor, actorId");
  }
  validateTtlSeconds(body.ttlSeconds);
  validateCapabilityList(body.capabilities, "capabilities");
  validateWalletBudget(body.capabilityConfigs, maxWalletBudgetUsd);
}

function validateReissueRequest(
  body: Partial<ReissueMapaeOptions>,
  maxWalletBudgetUsd: number,
): void {
  if (!body.actorId) {
    throw new HttpError(400, "Missing required field: actorId");
  }
  validateTtlSeconds(body.ttlSeconds);
  validateCapabilityList(body.replaceCapabilities, "replaceCapabilities");
  validateWalletBudget(body.capabilityConfigs, maxWalletBudgetUsd);
}

export function createMapaeHttpServer(options: MapaeHttpServerOptions = {}): {
  readonly server: Server;
  readonly controlPlane: MapaeControlPlane;
} {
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
        sendJson(res, 200, { status: "ok", issuer, signingAlgorithm, providers: activeProviders });
        return;
      }

      if (method === "GET" && pathname === "/.well-known/jwks.json") {
        sendJson(res, 200, controlPlane.getJwks());
        return;
      }

      if (method === "POST" && pathname === "/v1/verify") {
        const body = await readJsonBody<{
          token?: string;
          expectedIssuer?: string;
          checkRevocation?: boolean;
        }>(req, maxBodyBytes);
        if (!body.token) {
          throw new HttpError(400, "Missing required field: token");
        }
        const result = await controlPlane.verify(body.token, {
          expectedIssuer: body.expectedIssuer,
          checkRevocation: body.checkRevocation,
        });
        sendJson(res, 200, result);
        return;
      }

      // Management and audit routes require Bearer auth when apiKey is configured
      if (options.apiKey && !isAuthorized(req, options.apiKey)) {
        throw new HttpError(401, "Unauthorized");
      }

      if (method === "POST" && pathname === "/v1/mapae") {
        const body = await readJsonBody<Partial<IssueMapaeRequest>>(req, maxBodyBytes);
        validateIssueRequest(body, maxWalletBudgetUsd);
        const result = await controlPlane.issue(body as IssueMapaeRequest);
        sendJson(res, 201, result);
        return;
      }

      if (method === "GET" && pathname === "/v1/audit") {
        const mapaeId = parsedUrl.searchParams.get("mapaeId") ?? undefined;
        sendJson(res, 200, { events: controlPlane.getAuditLog(mapaeId) });
        return;
      }

      const idMatch = pathname.match(
        /^\/v1\/mapae\/([^/]+)(?:\/(reissue|suspend|resume|revoke))?$/,
      );
      if (idMatch) {
        const mapaeId = decodeURIComponent(idMatch[1]);
        const action = idMatch[2];

        if (method === "GET" && !action) {
          const record = controlPlane.getMapae(mapaeId);
          if (!record) {
            throw new HttpError(404, `Mapae not found: ${mapaeId}`);
          }
          sendJson(res, 200, record);
          return;
        }

        if (method === "POST" && action === "reissue") {
          const body = await readJsonBody<Partial<ReissueMapaeOptions>>(req, maxBodyBytes);
          validateReissueRequest(body, maxWalletBudgetUsd);
          const result = await controlPlane.reissue(mapaeId, body as ReissueMapaeOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "suspend") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req, maxBodyBytes);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = await controlPlane.suspend(mapaeId, body as LifecycleActionOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "resume") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req, maxBodyBytes);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = controlPlane.resume(mapaeId, body as LifecycleActionOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "revoke") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req, maxBodyBytes);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = await controlPlane.revoke(mapaeId, body as LifecycleActionOptions);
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
