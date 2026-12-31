import type { ClientAuth, NormalizedClientAuth } from "./clientauth.js";
import type { AuthorizationOptions } from "./authorization.js";
import { normalizeClientAuth } from "./clientauth.js";
import type { SessionStore } from "./session.js";
import type { ServerEvent } from "./errors.js";
import { isRecord } from "./crypto.js";

export type { ClientAuth } from "./clientauth.js";
export type { SessionStore, StoredSession } from "./session.js";

export interface SigilenServerOptions extends AuthorizationOptions {
  issuer: string;
  clientId: string;
  clientAuth: ClientAuth;
  /** The app's public origin, e.g. https://app.example.com. https, or http only on loopback. */
  baseUrl: string;
  routes?: {
    login?: string;
    signup?: string;
    callback?: string;
    logout?: string;
    backchannelLogout?: string | false;
  };
  /** Default "openid profile email offline_access"; must include openid. */
  scope?: string;
  /** RFC 8707 resources requested at sign-in. */
  resources?: readonly string[];
  postLogoutRedirectUri?: string;
  /** Default true when advertised; forced true when discovery requires PAR. */
  usePar?: boolean;
  session: {
    secret: string | readonly string[];
    cookieName?: string;
    rollingSeconds?: number;
    absoluteSeconds?: number;
    store?: SessionStore;
  };
  clockToleranceSeconds?: number;
  fetch?: typeof fetch;
  timeoutMs?: number;
  onEvent?: (e: ServerEvent) => void;
  /** Render a custom error response for an auth route. Default: text/plain with the error code. */
  onError?: (error: unknown, request: Request, context: { route: "login" | "callback" | "logout" }) => Response | Promise<Response>;
}

export interface NormalizedOptions extends AuthorizationOptions {
  readonly issuer: string;
  readonly issuerUrl: URL;
  readonly clientId: string;
  readonly clientAuth: NormalizedClientAuth;
  readonly baseUrl: string;
  readonly baseUrlSecure: boolean;
  readonly routes: {
    readonly login: string;
    readonly signup: string;
    readonly callback: string;
    readonly logout: string;
    readonly backchannelLogout: string | null;
  };
  readonly scope: string;
  readonly resources: readonly string[];
  readonly postLogoutRedirectUri: string;
  readonly usePar: boolean | null;
  readonly session: {
    readonly secrets: readonly string[];
    readonly cookieName: string | null;
    readonly rollingSeconds: number;
    readonly absoluteSeconds: number;
    readonly store: SessionStore | null;
  };
  readonly clockToleranceSeconds: number;
  readonly fetch: typeof fetch;
  readonly timeoutMs: number;
  readonly onEvent: ((e: ServerEvent) => void) | null;
  readonly onError:
    | ((error: unknown, request: Request, context: { route: "login" | "callback" | "logout" }) => Response | Promise<Response>)
    | null;
}

export function isLoopback(host: string): boolean {
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

/** https, or http only on a loopback address; no userinfo, query or fragment. */
export function checkEndpointUrl(raw: string, what: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new TypeError(`${what} must be a valid URL`);
  }
  if (url.protocol === "http:" && !isLoopback(url.hostname)) {
    throw new TypeError(`${what} must use https (http is allowed only on localhost)`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new TypeError(`${what} must use https`);
  }
  if (url.username !== "" || url.password !== "") throw new TypeError(`${what} must not contain userinfo`);
  if (url.search !== "" || url.hash !== "") throw new TypeError(`${what} must not contain a query or fragment`);
  return url;
}

function checkPath(raw: string, what: string): string {
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\") || raw.includes("?") || raw.includes("#")) {
    throw new TypeError(`${what} must be a same-origin path starting with "/"`);
  }
  return raw;
}

export function normalizeOptions(options: SigilenServerOptions): NormalizedOptions {
  if (!isRecord(options)) throw new TypeError("options are required");
  if (typeof options.issuer !== "string") throw new TypeError("issuer is required");
  const issuerUrl = checkEndpointUrl(options.issuer, "issuer");
  const issuer = issuerUrl.toString().replace(/\/+$/, "");

  if (typeof options.clientId !== "string" || options.clientId === "") throw new TypeError("clientId is required");
  const clientAuth = normalizeClientAuth(options.clientAuth);
  if (options.responseMode !== undefined && !["query","query.jwt","form_post.jwt"].includes(options.responseMode)) throw new TypeError("Unknown authorization response mode");
  if (options.responseMode === "form_post.jwt" && new URL(options.baseUrl).protocol !== "https:") throw new TypeError("Form callbacks require HTTPS");
  const key = options.dpopKey;
  if (key && (key.privateKey.extractable || key.privateKey.type !== "private" || key.publicKey.type !== "public" ||
      !key.publicKey.extractable || !key.privateKey.usages.includes("sign") ||
      [key.privateKey, key.publicKey].some(k => k.algorithm.name !== "ECDSA" || !("namedCurve" in k.algorithm) || k.algorithm.namedCurve !== "P-256"))) {
    throw new TypeError("Use a P-256 proof key with a non-exportable private key");
  }
  if (options.jar && (!options.jar.kid.trim() || options.jar.key.type !== "private")) throw new TypeError("Supply the registered request signing key and kid");

  if (typeof options.baseUrl !== "string") throw new TypeError("baseUrl is required");
  const baseUrlObj = checkEndpointUrl(options.baseUrl, "baseUrl");
  const baseUrl = baseUrlObj.toString().replace(/\/+$/, "");
  const baseUrlSecure = baseUrlObj.protocol === "https:";

  const r = options.routes ?? {};
  const routes = {
    login: checkPath(r.login ?? "/auth/login", "routes.login"),
    signup: checkPath(r.signup ?? "/auth/signup", "routes.signup"),
    callback: checkPath(r.callback ?? "/auth/callback", "routes.callback"),
    logout: checkPath(r.logout ?? "/auth/logout", "routes.logout"),
    backchannelLogout:
      r.backchannelLogout === undefined || r.backchannelLogout === false ? null : checkPath(r.backchannelLogout, "routes.backchannelLogout"),
  };

  const scope = options.scope ?? "openid profile email offline_access";
  if (typeof scope !== "string" || !scope.split(/\s+/).includes("openid")) {
    throw new TypeError('scope must include "openid"');
  }

  const resources = options.resources ?? [];
  for (const res of resources) {
    if (typeof res !== "string" || res === "") throw new TypeError("resources entries must be non-empty strings");
  }

  let postLogoutRedirectUri = options.postLogoutRedirectUri ?? `${baseUrl}/`;
  try {
    new URL(postLogoutRedirectUri);
  } catch {
    throw new TypeError("postLogoutRedirectUri must be a valid absolute URL");
  }

  if (options.usePar !== undefined && typeof options.usePar !== "boolean") throw new TypeError("usePar must be a boolean");

  if (!isRecord(options.session)) throw new TypeError("session is required");
  const secrets = typeof options.session.secret === "string" ? [options.session.secret] : [...(options.session.secret ?? [])];
  if (secrets.length === 0) throw new TypeError("session.secret is required");
  for (const s of secrets) {
    if (typeof s !== "string" || s.length < 32) throw new TypeError("session.secret must be at least 32 characters");
  }
  const rollingSeconds = options.session.rollingSeconds ?? 86_400;
  const absoluteSeconds = options.session.absoluteSeconds ?? 604_800;
  if (!(rollingSeconds > 0) || !(absoluteSeconds > 0)) throw new TypeError("session lifetimes must be positive");
  if (options.session.cookieName !== undefined && !/^[A-Za-z0-9_-]+$/.test(options.session.cookieName)) {
    throw new TypeError("session.cookieName must be a valid cookie name");
  }
  const store = options.session.store ?? null;
  if (routes.backchannelLogout !== null && (store === null || typeof store.deleteBy !== "function")) {
    throw new TypeError("routes.backchannelLogout requires session.store with a deleteBy() method");
  }

  const clockToleranceSeconds = options.clockToleranceSeconds ?? 60;
  if (typeof clockToleranceSeconds !== "number" || clockToleranceSeconds < 0 || clockToleranceSeconds > 120) {
    throw new TypeError("clockToleranceSeconds must be between 0 and 120");
  }
  const timeoutMs = options.timeoutMs ?? 5000;
  if (typeof timeoutMs !== "number" || timeoutMs <= 0) throw new TypeError("timeoutMs must be positive");

  return {
    issuer,
    issuerUrl,
    clientId: options.clientId,
    clientAuth,
    baseUrl,
    baseUrlSecure,
    routes,
    scope,
    resources,
    postLogoutRedirectUri,
    usePar: options.usePar ?? null,
    dpopKey: options.dpopKey,
    jar: options.jar,
    responseMode: options.responseMode ?? "query",
    session: {
      secrets,
      cookieName: options.session.cookieName ?? null,
      rollingSeconds,
      absoluteSeconds,
      store,
    },
    clockToleranceSeconds,
    // An unbound `fetch` reference throws "Illegal invocation" on workerd.
    fetch: options.fetch ?? ((input, init) => fetch(input, init)),
    timeoutMs,
    onEvent: options.onEvent ?? null,
    onError: options.onError ?? null,
  };
}
