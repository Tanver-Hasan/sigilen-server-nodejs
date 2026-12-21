import type { NextFunction, Request, RequestHandler, Response } from "express";
import { createSigilenServer, SigilenServer } from "./server.js";
import type { AccessTokenResult, RequestAuth } from "./server.js";
import type { SigilenServerOptions } from "./config.js";
import { SigilenServerError } from "./errors.js";
import { isRecord } from "./crypto.js";

declare module "express-serve-static-core" {
  interface Request {
    sigilen?: RequestAuth;
    sigilenServer?: SigilenServer;
  }
}

/** Wraps RequestAuth so pending Set-Cookie headers land on `res` immediately. */
function wrapRequestAuth(auth: RequestAuth, res: Response): RequestAuth {
  let applied = 0;
  const flush = (): void => {
    const headers = auth.setCookieHeaders();
    for (; applied < headers.length; applied++) {
      if (res.headersSent) {
        throw new Error("sigilen: cannot set session cookies after the response headers were sent");
      }
      res.append("set-cookie", headers[applied] ?? "");
    }
  };
  flush();
  return {
    get user() {
      return auth.user;
    },
    get isAuthenticated() {
      return auth.isAuthenticated;
    },
    get session() {
      return auth.session;
    },
    async getAccessToken(options?: { resource?: string; scope?: string }): Promise<AccessTokenResult> {
      try {
        return await auth.getAccessToken(options);
      } finally {
        flush();
      }
    },
    setCookieHeaders() {
      return auth.setCookieHeaders();
    },
    commit(response: Response2): Response2 {
      return auth.commit(response) as Response2;
    },
  };
}

type Response2 = globalThis.Response;

async function readRawBody(req: Request): Promise<string | undefined> {
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  // If body-parser already consumed a urlencoded body, re-encode it.
  if (isRecord(req.body)) {
    const form = new URLSearchParams();
    for (const [k, v] of Object.entries(req.body)) {
      if (typeof v === "string") form.set(k, v);
      else if (Array.isArray(v)) for (const item of v) if (typeof item === "string") form.append(k, item);
    }
    return form.toString();
  }
  if (!req.readable || req.readableEnded) return undefined;
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : (chunk as Buffer));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function toFetchRequest(req: Request, baseUrl: string): Promise<globalThis.Request> {
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (typeof value === "string") headers.set(name, value);
    else if (Array.isArray(value)) headers.set(name, value.join(", "));
  }
  const body = await readRawBody(req);
  if (body !== undefined && !headers.has("content-type")) headers.set("content-type", "application/x-www-form-urlencoded");
  return new globalThis.Request(`${baseUrl}${req.originalUrl}`, {
    method: req.method,
    headers,
    ...(body !== undefined ? { body } : {}),
  });
}

async function sendFetchResponse(res: Response, response: globalThis.Response): Promise<void> {
  res.status(response.status);
  response.headers.forEach((value, name) => {
    if (name.toLowerCase() !== "set-cookie") res.setHeader(name, value);
  });
  const setCookies = typeof response.headers.getSetCookie === "function" ? response.headers.getSetCookie() : [];
  if (setCookies.length > 0) res.append("set-cookie", setCookies);
  const buf = Buffer.from(await response.arrayBuffer());
  res.send(buf);
}

/**
 * Express middleware: serves the auth routes and sets `req.sigilen` to the
 * RequestAuth for every other request. The request URL is built from the
 * configured `baseUrl` + `req.originalUrl`.
 */
export function sigilen(config: SigilenServer | SigilenServerOptions): RequestHandler {
  const server = config instanceof SigilenServer ? config : createSigilenServer(config);
  return (req: Request, res: Response, next: NextFunction): void => {
    void (async (): Promise<void> => {
      const fetchReq = await toFetchRequest(req, server.options.baseUrl);
      const handled = await server.handle(fetchReq);
      if (handled !== null) {
        await sendFetchResponse(res, handled);
        return;
      }
      const auth = await server.forRequest(fetchReq);
      req.sigilen = wrapRequestAuth(auth, res);
      req.sigilenServer = server;
      next();
    })().catch((e: unknown) => {
      if (e instanceof SigilenServerError) {
        res.status(e.status === 503 ? 503 : 500).type("text/plain").send(`Authentication service error (${e.code}).`);
        return;
      }
      next(e);
    });
  };
}

/**
 * Requires an authenticated session. A browser GET without one is redirected
 * to the login route with its path as returnTo; anything else gets 401 JSON.
 */
export function requiresAuth(): RequestHandler {
  return (req: Request, res: Response, next: NextFunction): void => {
    const auth = req.sigilen;
    const server = req.sigilenServer;
    if (auth !== undefined && auth.isAuthenticated) {
      next();
      return;
    }
    const accept = req.get("accept") ?? "";
    if (req.method === "GET" && accept.includes("text/html") && server !== undefined) {
      res.redirect(302, `${server.options.routes.login}?returnTo=${encodeURIComponent(req.originalUrl)}`);
      return;
    }
    res.status(401).json({ error: "login_required" });
  };
}

export function getSigilen(req: Request): RequestAuth | null {
  return req.sigilen ?? null;
}
