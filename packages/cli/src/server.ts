import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {
  InvalidTransitionError,
  MapaeControlPlane,
  type IssueMapaeRequest,
  type LifecycleActionOptions,
  type ProviderRegistry,
  type ReissueMapaeOptions,
  type SigningAlgorithm,
} from "@agent-mapae/core";
import { createMockProviderRegistry } from "@agent-mapae/providers-mock";

export interface MapaeHttpServerOptions {
  readonly issuer?: string;
  readonly signingAlgorithm?: SigningAlgorithm;
  readonly providers?: ProviderRegistry;
}

class HttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

async function readJsonBody<T>(req: IncomingMessage): Promise<T> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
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

export function createMapaeHttpServer(options: MapaeHttpServerOptions = {}): {
  readonly server: Server;
  readonly controlPlane: MapaeControlPlane;
} {
  const issuer = options.issuer ?? "https://mapae.example.org";
  const signingAlgorithm = options.signingAlgorithm ?? "EdDSA";
  const providers = options.providers ?? createMockProviderRegistry();
  const controlPlane = new MapaeControlPlane({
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

      if (method === "POST" && pathname === "/v1/mapae") {
        const body = await readJsonBody<Partial<IssueMapaeRequest>>(req);
        if (!body.name || !body.sponsor || !body.actorId) {
          throw new HttpError(400, "Missing required fields: name, sponsor, actorId");
        }
        const result = await controlPlane.issue(body as IssueMapaeRequest);
        sendJson(res, 201, result);
        return;
      }

      if (method === "POST" && pathname === "/v1/verify") {
        const body = await readJsonBody<{ token?: string; expectedIssuer?: string; checkRevocation?: boolean }>(req);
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

      if (method === "GET" && pathname === "/v1/audit") {
        const mapaeId = parsedUrl.searchParams.get("mapaeId") ?? undefined;
        sendJson(res, 200, { events: controlPlane.getAuditLog(mapaeId) });
        return;
      }

      const idMatch = pathname.match(/^\/v1\/mapae\/([^/]+)(?:\/(reissue|suspend|resume|revoke))?$/);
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
          const body = await readJsonBody<Partial<ReissueMapaeOptions>>(req);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = await controlPlane.reissue(mapaeId, body as ReissueMapaeOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "suspend") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = await controlPlane.suspend(mapaeId, body as LifecycleActionOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "resume") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req);
          if (!body.actorId) {
            throw new HttpError(400, "Missing required field: actorId");
          }
          const result = controlPlane.resume(mapaeId, body as LifecycleActionOptions);
          sendJson(res, 200, result);
          return;
        }

        if (method === "POST" && action === "revoke") {
          const body = await readJsonBody<Partial<LifecycleActionOptions>>(req);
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
      sendJson(res, 500, { error: err instanceof Error ? err.message : "Internal server error" });
    }
  });

  return { server, controlPlane };
}
