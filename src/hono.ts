import type { Context, Env, MiddlewareHandler } from "hono";
import { createSigilenServer, SigilenServer } from "./server.js";
import type { RequestAuth } from "./server.js";
import type { SigilenServerOptions } from "./config.js";
import { SigilenServerError } from "./errors.js";

export type SigilenVariables = { sigilen: RequestAuth | null; sigilenServer: SigilenServer };

type HonoConfig = SigilenServerOptions | SigilenServer | ((c: Context) => SigilenServerOptions);

// Object configs share one SigilenServer per config object identity, created eagerly
// at sigilen() call time so config errors surface at startup.
const serverByOptions = new WeakMap<SigilenServerOptions, SigilenServer>();

// Function configs (Workers `c.env`) are memoized by a stable JSON of the
// options; function and object-instance values (fetch, onEvent, store,
// privateKey, onError) are compared by identity so different
// instances never collide.
const fnServerCache = new Map<string, SigilenServer>();
const FN_CACHE_MAX = 16;
const identityIds = new WeakMap<object, number>();
let nextIdentityId = 0;

function isPlainObject(value: object): boolean {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function cacheKey(options: SigilenServerOptions): string {
  return JSON.stringify(options, (_key, value: unknown) => {
    // Only functions and non-plain objects (stores, CryptoKeys, replay caches)
    // compare by identity; plain option objects serialize by content.
    if (typeof value === "function" || (typeof value === "object" && value !== null && !Array.isArray(value) && !isPlainObject(value))) {
      let id = identityIds.get(value);
      if (id === undefined) {
        id = ++nextIdentityId;
        identityIds.set(value, id);
      }
      return `identity:${id}`;
    }
    return value;
  });
}

function serverFromOptions(options: SigilenServerOptions): SigilenServer {
  let server = serverByOptions.get(options);
  if (server === undefined) {
    server = createSigilenServer(options);
    serverByOptions.set(options, server);
  }
  return server;
}

function serverForConfig(config: HonoConfig, c: Context): SigilenServer {
  if (typeof config === "function") {
    const options = config(c);
    const key = cacheKey(options);
    let server = fnServerCache.get(key);
    if (server === undefined) {
      server = createSigilenServer(options);
      if (fnServerCache.size >= FN_CACHE_MAX) {
        const oldest = fnServerCache.keys().next();
        if (!oldest.done) fnServerCache.delete(oldest.value);
      }
      fnServerCache.set(key, server);
    }
    return server;
  }
  if (config instanceof SigilenServer) return config;
  return serverFromOptions(config);
}

function errorResponse(e: SigilenServerError): Response {
  const status = e.status === 503 ? 503 : 500;
  return new Response(`Authentication service error (${e.code}).`, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}

/**
 * Hono middleware: serves the auth routes and sets `c.get("sigilen")` to the
 * RequestAuth for every other request. Pending Set-Cookie headers (rolling
 * renewal, refresh rotation, cleared sessions) are appended to the response
 * after next().
 */
export function sigilen<E extends Env = Env>(
  config: HonoConfig,
): MiddlewareHandler<{ Bindings: E["Bindings"]; Variables: SigilenVariables }> {
  // Eager creation for object configs: invalid options throw here, not per request.
  if (typeof config !== "function" && !(config instanceof SigilenServer)) serverFromOptions(config);
  return async (c, next) => {
    let server: SigilenServer;
    try {
      server = serverForConfig(config, c);
    } catch (e) {
      if (e instanceof SigilenServerError) return errorResponse(e);
      throw e;
    }
    try {
      const handled = await server.handle(c.req.raw);
      if (handled !== null) return handled;
      const auth = await server.forRequest(c.req.raw);
      c.set("sigilen", auth);
      c.set("sigilenServer", server);
      await next();
      for (const sc of auth.setCookieHeaders()) c.res.headers.append("set-cookie", sc);
    } catch (e) {
      if (e instanceof SigilenServerError) return errorResponse(e);
      throw e;
    }
  };
}

/**
 * Requires an authenticated session. A browser GET without one is redirected
 * to the login route with its path as returnTo; anything else gets 401 JSON.
 */
export function requiresAuth(): MiddlewareHandler<{ Variables: SigilenVariables }> {
  return async (c, next) => {
    const auth = c.get("sigilen") as RequestAuth | null | undefined;
    const server = c.get("sigilenServer") as SigilenServer | undefined;
    if (auth !== null && auth !== undefined && auth.isAuthenticated) {
      await next();
      return;
    }
    const accept = c.req.header("accept") ?? "";
    if (c.req.method === "GET" && accept.includes("text/html") && server !== undefined) {
      const url = new URL(c.req.url);
      const returnTo = url.pathname + url.search;
      return c.redirect(`${server.options.routes.login}?returnTo=${encodeURIComponent(returnTo)}`, 302);
    }
    return c.json({ error: "login_required" }, 401);
  };
}

export function getSigilen(c: Context): RequestAuth | null {
  const value = c.get("sigilen") as RequestAuth | null | undefined;
  return value ?? null;
}
