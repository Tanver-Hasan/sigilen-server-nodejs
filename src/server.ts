import { createRemoteJWKSet, customFetch, jwtVerify, errors as joseErrors, type JWTVerifyGetKey } from "jose";
import { normalizeOptions, type NormalizedOptions, type SigilenServerOptions } from "./config.js";
import { ClientAuthenticator } from "./clientauth.js";
import { details, invalid, requestObject, Sender, signedResponse, type AuthorizationDetail } from "./authorization.js";
import { ServerGrants } from "./grants.js";
import { Discovery, type IssuerMetadata } from "./discovery.js";
import { SigilenServerError, isSigilenServerError, networkError, sanitizeDescription, serverErrorCode } from "./errors.js";
import { deriveKey, isRecord, open, randomUrlSafe, seal, sha256Url, timingSafeEqualString } from "./crypto.js";
import { deleteCookie, parseCookies, serializeCookie } from "./cookies.js";
import { algorithmsFor, organizationFromClaims, userClaimsFromIdToken, verifyIdToken } from "./idtoken.js";
import { InMemoryReplayCache } from "./replay-cache.js";
import { isStoredSession, type AccessTokenEntry, type StoredSession } from "./session.js";

const SESSION_KEY_INFO = "sigilen-server session v1";
const TRANSACTION_KEY_INFO = "sigilen-server transaction v1";
const TXN_LIFETIME_SECONDS = 600;
const TXN_COOKIE_CAP = 5;
const CHUNK_SIZE = 3800;
const MAX_CHUNKS = 10;
const ROLLING_RENEW_AGE_SECONDS = 60;
const REFRESH_MARGIN_SECONDS = 60;
const REFRESH_RESULT_TTL_SECONDS = 60;
const LOGOUT_TOKEN_MAX_LIFETIME = 120;
const BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout";

export interface LoginOptions {
  authorizationDetails?: readonly AuthorizationDetail[];
  returnTo?: string;
  prompt?: string;
  loginHint?: string;
  organization?: string;
  connection?: string;
  maxAge?: number;
  acrValues?: readonly string[];
  uiLocales?: readonly string[];
  /** "signup" sends screen_hint=signup; "login" is the default (no parameter). */
  screen?: "login" | "signup";
}

export type UserClaims = Record<string, unknown>;

export interface AccessTokenResult {
  readonly authorizationDetails?: readonly AuthorizationDetail[];
  fetch(input: string | URL, init?: RequestInit): Promise<Response>;
  readonly accessToken: string;
  readonly tokenType: "Bearer" | "DPoP";
  readonly expiresAt: number; // epoch seconds
  readonly scope: string;
}

export interface RequestAuth {
  readonly user: UserClaims | null;
  readonly isAuthenticated: boolean;
  readonly session: {
    readonly expiresAt: number;
    readonly authTime: number | null;
    readonly organization: { readonly id: string; readonly name: string | null; readonly roles: readonly string[] } | null;
  } | null;
  getAccessToken(options?: { resource?: string; scope?: string }): Promise<AccessTokenResult>;
  setCookieHeaders(): readonly string[];
  commit(response: Response): Response;
}

interface TransactionPayload {
  dpopJkt?: string;
  responseMode?: string;
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  redirectUri: string;
  maxAge: number | null;
  resources: string[];
  scope: string;
  createdAt: number;
}

interface RefreshResult {
  readonly authorizationDetails?: readonly AuthorizationDetail[];
  readonly refreshToken: string;
  readonly accessToken: string | null;
  readonly expiresAt: number | null;
  readonly scope: string | null;
  readonly idToken: string | null;
}

const CLEAR_SESSION_CODES = new Set(["invalid_grant", "invalid_client", "unauthorized_client", "invalid_token"]);

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

export function sanitizeReturnTo(value: unknown): string {
  if (typeof value !== "string") return "/";
  // eslint-disable-next-line no-control-regex
  if (!value.startsWith("/") || value.startsWith("//") || value.startsWith("/\\") || /\p{Cc}/u.test(value)) return "/";
  return value;
}

export class SigilenServer {
  readonly grants: ServerGrants;
  readonly sender: Sender;
  readonly options: NormalizedOptions;
  private readonly discovery: Discovery;
  private readonly authenticator: ClientAuthenticator;
  private readonly sessionKeys: Promise<readonly Uint8Array[]>;
  private readonly transactionKeys: Promise<readonly Uint8Array[]>;
  private jwksSet: JWTVerifyGetKey | null = null;
  private readonly refreshInFlight = new Map<string, { promise: Promise<RefreshResult>; settledAt: number | null; audience: string; scope: string | undefined }>();
  private readonly logoutReplay = new InMemoryReplayCache();

  constructor(options: SigilenServerOptions) {
    this.options = normalizeOptions(options);
    this.discovery = new Discovery(this.options);
    this.sender = new Sender(this.options);
    this.grants = new ServerGrants(this.options, this.discovery, this.sender, () => this.keys(), (url, form, empty) => this.postForm(url, form, empty));
    this.authenticator = new ClientAuthenticator(this.options.clientAuth, this.options.clientId, this.options.issuer);
    this.sessionKeys = Promise.all(this.options.session.secrets.map((s) => deriveKey(s, SESSION_KEY_INFO)));
    this.transactionKeys = Promise.all(this.options.session.secrets.map((s) => deriveKey(s, TRANSACTION_KEY_INFO)));
  }

  private event(event: string, code?: string): void {
    this.options.onEvent?.(code === undefined ? { event } : { event, code });
  }

  private async keys(): Promise<JWTVerifyGetKey> {
    if (this.jwksSet === null) {
      const meta = await this.discovery.metadata();
      this.jwksSet = createRemoteJWKSet(new URL(meta.jwksUri), {
        timeoutDuration: this.options.timeoutMs,
        cooldownDuration: 30_000,
        cacheMaxAge: 300_000,
        [customFetch]: this.options.fetch,
      });
    }
    return this.jwksSet;
  }

  private sessionCookieName(): string {
    return this.options.session.cookieName ?? (this.options.baseUrlSecure ? "__Host-sigilen_session" : "sigilen_session");
  }

  private txnPrefix(): string {
    return this.options.baseUrlSecure ? "__Host-sigilen_txn_" : "sigilen_txn_";
  }

  private async txnCookieName(state: string): Promise<string> {
    return this.txnPrefix() + (await sha256Url(state)).slice(0, 16);
  }

  /** POST a urlencoded form with client auth. Returns {status, body}; transport/redirect/JSON failures throw network_error. */
  private async postForm(url: string, form: URLSearchParams, empty = false): Promise<{ status: number; body: Record<string, unknown> }> {
    const res = await this.sender.send(new URL(url), {
      method: "POST", body: form, headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    }, undefined, (headers) => this.authenticator.apply(form, headers));
    if (empty && res.status === 200) return { status: 200, body: {} };
    if (res.status >= 300 && res.status < 400) {
      throw new SigilenServerError("network_error", 503, "Sigilen redirected an endpoint request.");
    }
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      throw networkError(new Error("invalid JSON"));
    }
    if (!isRecord(body)) throw networkError(new Error("invalid JSON"));
    return { status: res.status, body };
  }

  /** Serves the auth routes; null for any other path. */
  async handle(request: Request): Promise<Response | null> {
    const path = new URL(request.url).pathname;
    const r = this.options.routes;
    const method = request.method;
    if (path === r.login) return method === "GET" ? this.login(request) : new Response("Method not allowed", { status: 405 });
    if (path === r.signup) return method === "GET" ? this.login(request, { screen: "signup" }) : new Response("Method not allowed", { status: 405 });
    if (path === r.callback) return method === (this.options.responseMode === "form_post.jwt" ? "POST" : "GET") ? this.callback(request) : new Response("Method not allowed", { status: 405 });
    if (path === r.logout) {
      return method === "GET" || method === "POST" ? this.logout(request) : new Response("Method not allowed", { status: 405 });
    }
    if (r.backchannelLogout !== null && path === r.backchannelLogout) {
      return method === "POST" ? this.backchannelLogout(request) : new Response("Method not allowed", { status: 405 });
    }
    return null;
  }

  async login(request: Request, opts: LoginOptions = {}): Promise<Response> {
    try {
      return await this.doLogin(request, opts);
    } catch (e) {
      return this.routeError("login", e, request);
    }
  }

  private async doLogin(request: Request, opts: LoginOptions): Promise<Response> {
    const meta = await this.discovery.metadata();
    const state = randomUrlSafe(32);
    const nonce = randomUrlSafe(32);
    const verifier = randomUrlSafe(32);
    const challenge = await sha256Url(verifier);
    const redirectUri = this.options.baseUrl + this.options.routes.callback;

    const params = new URLSearchParams();
    params.set("response_type", "code");
    params.set("client_id", this.options.clientId);
    params.set("redirect_uri", redirectUri);
    params.set("scope", this.options.scope);
    params.set("state", state);
    params.set("nonce", nonce);
    params.set("code_challenge", challenge);
    params.set("code_challenge_method", "S256");
    params.set("response_mode", this.options.responseMode ?? "query");
    const dpopJkt = await this.sender.thumbprint();
    if (dpopJkt) params.set("dpop_jkt", dpopJkt);
    if (opts.authorizationDetails !== undefined) params.set("authorization_details", JSON.stringify(details(opts.authorizationDetails)));
    for (const r of this.options.resources) params.append("resource", r);
    if (opts.organization !== undefined) params.set("organization", opts.organization);
    if (opts.connection !== undefined) params.set("connection", opts.connection);
    if (opts.loginHint !== undefined) params.set("login_hint", opts.loginHint);
    if (opts.prompt !== undefined) params.set("prompt", opts.prompt);
    if (opts.maxAge !== undefined) params.set("max_age", String(Math.floor(opts.maxAge)));
    if (opts.acrValues !== undefined) params.set("acr_values", opts.acrValues.join(" "));
    if (opts.uiLocales !== undefined) params.set("ui_locales", opts.uiLocales.join(" "));
    if (opts.screen === "signup") params.set("screen_hint", "signup");

    const txn: TransactionPayload = {
      dpopJkt, responseMode: this.options.responseMode,
      state,
      nonce,
      verifier,
      returnTo: sanitizeReturnTo(opts.returnTo),
      redirectUri,
      maxAge: opts.maxAge !== undefined ? Math.floor(opts.maxAge) : null,
      resources: [...this.options.resources],
      scope: this.options.scope,
      createdAt: nowSec(),
    };
    const txnValue = await seal(txn, (await this.transactionKeys)[0] ?? new Uint8Array(32), TXN_LIFETIME_SECONDS);
    const txnName = await this.txnCookieName(state);

    const setCookies: string[] = [];
    // Cap live transaction cookies: delete the oldest beyond TXN_COOKIE_CAP - 1.
    const existing = [...parseCookies(request).keys()].filter((n) => n.startsWith(this.txnPrefix()));
    const excess = existing.length - (TXN_COOKIE_CAP - 1);
    for (let i = 0; i < excess; i++) {
      const old = existing[i];
      if (old !== undefined) setCookies.push(deleteCookie(old, this.options.baseUrlSecure));
    }
    setCookies.push(serializeCookie(txnName, txnValue, { secure: this.options.baseUrlSecure, maxAgeSeconds: TXN_LIFETIME_SECONDS, formPost: this.options.responseMode === "form_post.jwt" }));

    const usePar = meta.requirePushedAuthorizationRequests || this.options.usePar === true || (this.options.usePar === null && meta.parEndpoint !== null);
    if (opts.authorizationDetails !== undefined && !usePar) throw new SigilenServerError("par_required", 400, "Rich authorization requires PAR.");
    const authorization = await requestObject(params, this.options);
    let location: string;
    if (usePar) {
      if (meta.parEndpoint === null) {
        throw new SigilenServerError("invalid_request", 500, "PAR is enabled but the issuer does not advertise a PAR endpoint.");
      }
      const { status, body } = await this.postForm(meta.parEndpoint, authorization);
      const requestUri = body["request_uri"];
      if (status < 200 || status > 299 || typeof requestUri !== "string") {
        throw new SigilenServerError(serverErrorCode(body["error"], "invalid_request"), 400, "The pushed authorization request failed.");
      }
      const target = new URL(meta.authorizationEndpoint);
      target.searchParams.set("client_id", this.options.clientId);
      target.searchParams.set("request_uri", requestUri);
      location = target.toString();
    } else {
      const target = new URL(meta.authorizationEndpoint);
      for (const [k, v] of authorization) target.searchParams.append(k, v);
      location = target.toString();
    }
    this.event("login_started");
    const headers = new Headers({ location });
    for (const c of setCookies) headers.append("set-cookie", c);
    return new Response(null, { status: 302, headers });
  }

  private async routeError(route: "login" | "callback" | "logout", e: unknown, request: Request): Promise<Response> {
    const err = isSigilenServerError(e) ? e : new SigilenServerError("invalid_request", 500, "The request failed.", { cause: e });
    this.event(`${route}_failed`, err.code);
    let res: Response;
    if (this.options.onError !== null) {
      res = await this.options.onError(err, request, { route });
    } else {
      const status = err.status === 503 ? 503 : 400;
      res = new Response(`Request failed (${err.code}).`, {
        status,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }
    // Whatever the outcome, an in-flight transaction cookie must be deleted.
    if (route === "callback") {
      const state = new URL(request.url).searchParams.get("state");
      if (state !== null) {
        const deleteTxn = deleteCookie(await this.txnCookieName(state), this.options.baseUrlSecure);
        const out = new Response(res.body, res);
        out.headers.append("set-cookie", deleteTxn);
        res = out;
      }
    }
    return res;
  }

  async callback(request: Request): Promise<Response> {
    try {
      if (this.options.responseMode !== "query") request = await signedResponse(request, this.options, await this.keys());
      else if (request.method !== "GET" || new URL(request.url).searchParams.has("response")) invalid();
      return await this.doCallback(request);
    } catch (e) {
      return this.routeError("callback", e, request);
    }
  }

  private async doCallback(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const meta = await this.discovery.metadata();

    const errorParam = url.searchParams.get("error");
    if (errorParam !== null) {
      throw new SigilenServerError(serverErrorCode(errorParam, "invalid_request"), 400, "Sigilen refused the sign-in.");
    }
    const iss = url.searchParams.get("iss");
    if (meta.authorizationResponseIssParameterSupported) {
      if (iss !== this.options.issuer) throw new SigilenServerError("invalid_request", 400, "The callback issuer did not match.");
    } else if (iss !== null && iss !== this.options.issuer) {
      throw new SigilenServerError("invalid_request", 400, "The callback issuer did not match.");
    }
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (code === null || state === null) throw new SigilenServerError("invalid_request", 400, "The callback was incomplete.");

    const cookies = parseCookies(request);
    const txnName = await this.txnCookieName(state);
    const deleteTxn = deleteCookie(txnName, this.options.baseUrlSecure);
    const txnJwe = cookies.get(txnName);
    if (txnJwe === undefined) throw new SigilenServerError("invalid_state", 400, "The sign-in transaction is missing or expired.");
    const opened = await open<unknown>(txnJwe, await this.transactionKeys);
    if (opened === null || !isRecord(opened.data) || opened.exp <= nowSec()) {
      throw new SigilenServerError("invalid_state", 400, "The sign-in transaction is missing or expired.");
    }
    const txn = opened.data;
    const dpopJkt = await this.sender.thumbprint();
    if (txn.dpopJkt !== dpopJkt || (txn.responseMode ?? "query") !== this.options.responseMode) invalid();
    if (
      typeof txn["state"] !== "string" ||
      !timingSafeEqualString(txn["state"], state) ||
      typeof txn["nonce"] !== "string" ||
      typeof txn["verifier"] !== "string" ||
      typeof txn["redirectUri"] !== "string" ||
      typeof txn["returnTo"] !== "string" ||
      typeof txn["createdAt"] !== "number" ||
      nowSec() - txn["createdAt"] > TXN_LIFETIME_SECONDS
    ) {
      throw new SigilenServerError("invalid_state", 400, "The sign-in transaction is missing or expired.");
    }
    const txnResources = Array.isArray(txn["resources"]) ? txn["resources"].filter((r): r is string => typeof r === "string") : [];
    const txnScope = typeof txn["scope"] === "string" ? txn["scope"] : this.options.scope;
    const txnMaxAge = typeof txn["maxAge"] === "number" ? txn["maxAge"] : undefined;

    const form = new URLSearchParams();
    form.set("grant_type", "authorization_code");
    form.set("code", code);
    form.set("redirect_uri", txn["redirectUri"]);
    form.set("code_verifier", txn["verifier"]);
    for (const r of txnResources) form.append("resource", r);
    const { status, body } = await this.postForm(meta.tokenEndpoint, form);
    if (status !== 200) {
      const code2 = serverErrorCode(body["error"], "invalid_request");
      const desc = sanitizeDescription(body["error_description"]);
      throw new SigilenServerError(code2, 400, desc !== "" ? desc : "Token exchange failed.");
    }
    const tokenType = body["token_type"];
    if (typeof tokenType !== "string" || tokenType.toLowerCase() !== this.sender.type.toLowerCase()) {
      throw new SigilenServerError("invalid_token", 400, "The token response was refused.");
    }
    const idToken = body["id_token"];
    const expiresIn = body["expires_in"];
    if (typeof idToken !== "string" || idToken === "" || typeof expiresIn !== "number") {
      throw new SigilenServerError("invalid_token", 400, "The token response was refused.");
    }
    const accessToken = typeof body["access_token"] === "string" ? body["access_token"] : null;
    const refreshToken = typeof body["refresh_token"] === "string" ? body["refresh_token"] : null;
    const scopeStr = typeof body["scope"] === "string" ? body["scope"] : txnScope;

    const verified = await verifyIdToken(idToken, await this.keys(), {
      issuer: this.options.issuer,
      clientId: this.options.clientId,
      nonce: txn["nonce"],
      ...(txnMaxAge !== undefined ? { maxAgeSeconds: txnMaxAge } : {}),
      now: new Date(),
      clockToleranceSeconds: this.options.clockToleranceSeconds,
      algorithms: algorithmsFor(meta.idTokenSigningAlgValues),
      ...(accessToken !== null ? { accessToken } : {}),
    });

    const accessTokens: AccessTokenEntry[] = [];
    if (accessToken !== null) {
      if (txnResources.length === 1) {
        accessTokens.push({ audience: txnResources[0] ?? "", token: accessToken, expiresAt: nowSec() + expiresIn, scope: scopeStr });
      } else if (txnResources.length === 0) {
        accessTokens.push({ audience: this.options.issuer, token: accessToken, expiresAt: nowSec() + expiresIn, scope: scopeStr });
      }
    }
    if (body.authorization_details !== undefined) {
      const granted = details(body.authorization_details);
      for (const [index, token] of accessTokens.entries()) accessTokens[index] = { ...token, authorizationDetails: granted };
    }
    const session: StoredSession = {
      dpopJkt,
      id: randomUrlSafe(32),
      user: userClaimsFromIdToken(verified.payload),
      idToken,
      refreshToken,
      accessTokens,
      oidcSid: verified.sid,
      sub: verified.subject,
      authTime: verified.authTime,
      createdAt: nowSec(),
      lastActiveAt: nowSec(),
      resources: txnResources,
      scope: scopeStr,
    };
    const setCookies = [deleteTxn, ...(await this.writeSession(session, cookies))];
    // Fixation hygiene: a session the request already carried leaves the store (SV-08).
    if (this.options.session.store !== null) {
      const oldJwe = this.sessionJweFromCookies(cookies);
      if (oldJwe !== undefined) {
        const old = await open<unknown>(oldJwe, await this.sessionKeys);
        if (old !== null && isRecord(old.data) && typeof old.data["id"] === "string" && old.data["id"] !== session.id) {
          await this.options.session.store.delete(old.data["id"]);
        }
      }
    }
    this.event("session_started");
    const headers = new Headers({ location: sanitizeReturnTo(txn["returnTo"]), "cache-control": "no-store" });
    for (const c of setCookies) headers.append("set-cookie", c);
    return new Response(null, { status: 302, headers });
  }

  /** Encrypts and serializes the session cookie (or the store-pointer cookie). */
  private async writeSession(session: StoredSession, requestCookies: Map<string, string>): Promise<string[]> {
    const name = this.sessionCookieName();
    const secure = this.options.baseUrlSecure;
    const now = nowSec();
    const expiresAtSec = Math.min(session.lastActiveAt + this.options.session.rollingSeconds, session.createdAt + this.options.session.absoluteSeconds);
    const maxAge = Math.max(1, expiresAtSec - now);
    const key = (await this.sessionKeys)[0];
    if (key === undefined) throw new SigilenServerError("invalid_request", 500, "No session key.");

    const out: string[] = [];
    let chunkCount = 0;
    if (this.options.session.store !== null) {
      await this.options.session.store.set(session.id, session, expiresAtSec);
      const jwe = await seal({ id: session.id }, key, expiresAtSec - now);
      out.push(serializeCookie(name, jwe, { secure, maxAgeSeconds: maxAge }));
    } else {
      const jwe = await seal(session, key, expiresAtSec - now);
      if (jwe.length <= CHUNK_SIZE) {
        out.push(serializeCookie(name, jwe, { secure, maxAgeSeconds: maxAge }));
      } else {
        const chunks = Math.ceil(jwe.length / CHUNK_SIZE);
        if (chunks > MAX_CHUNKS) {
          throw new SigilenServerError("invalid_request", 500, "The session is too large for a cookie; configure session.store.");
        }
        chunkCount = chunks;
        out.push(deleteCookie(name, secure));
        for (let i = 0; i < chunks; i++) {
          out.push(serializeCookie(`${name}.${i}`, jwe.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE), { secure, maxAgeSeconds: maxAge }));
        }
      }
    }
    // Expire stale chunks from a previous, larger write.
    for (let i = chunkCount; i < MAX_CHUNKS; i++) {
      if (requestCookies.has(`${name}.${i}`)) out.push(deleteCookie(`${name}.${i}`, secure));
    }
    return out;
  }

  private clearSessionCookies(requestCookies: Map<string, string>): string[] {
    const name = this.sessionCookieName();
    const secure = this.options.baseUrlSecure;
    const out: string[] = [];
    if (requestCookies.has(name)) out.push(deleteCookie(name, secure));
    for (let i = 0; i < MAX_CHUNKS; i++) {
      if (requestCookies.has(`${name}.${i}`)) out.push(deleteCookie(`${name}.${i}`, secure));
    }
    if (out.length === 0) out.push(deleteCookie(name, secure));
    return out;
  }

  private sessionJweFromCookies(cookies: Map<string, string>): string | undefined {
    const name = this.sessionCookieName();
    const jwe = cookies.get(name);
    if (jwe !== undefined) return jwe;
    const parts: string[] = [];
    for (let i = 0; i < MAX_CHUNKS; i++) {
      const part = cookies.get(`${name}.${i}`);
      if (part === undefined) break;
      parts.push(part);
    }
    return parts.length > 0 ? parts.join("") : undefined;
  }

  /** Reads and validates the session cookie/store. Never throws: a bad cookie ⇒ null session + clear headers. */
  private async readSession(request: Request): Promise<{ session: StoredSession | null; pendingCookies: string[]; cookies: Map<string, string> }> {
    const cookies = parseCookies(request);
    const name = this.sessionCookieName();
    const clear = (): string[] => this.clearSessionCookies(cookies);

    const jwe = this.sessionJweFromCookies(cookies);
    if (jwe === undefined) return { session: null, pendingCookies: [], cookies };

    const opened = await open<unknown>(jwe, await this.sessionKeys);
    const now = nowSec();
    if (opened === null || opened.exp <= now) {
      return { session: null, pendingCookies: clear(), cookies };
    }

    let session: StoredSession | null = null;
    if (this.options.session.store !== null) {
      const d = opened.data;
      if (isRecord(d) && typeof d["id"] === "string") {
        const stored = await this.options.session.store.get(d["id"]);
        if (stored !== null && isStoredSession(stored)) session = stored;
      }
    } else if (isStoredSession(opened.data)) {
      session = opened.data;
    }
    if (session === null || session.dpopJkt !== await this.sender.thumbprint()) return { session: null, pendingCookies: clear(), cookies };

    const rollingEnd = session.lastActiveAt + this.options.session.rollingSeconds;
    const absoluteEnd = session.createdAt + this.options.session.absoluteSeconds;
    if (now > Math.min(rollingEnd, absoluteEnd)) {
      if (this.options.session.store !== null) await this.options.session.store.delete(session.id);
      this.event("session_expired");
      return { session: null, pendingCookies: clear(), cookies };
    }
    return { session, pendingCookies: [], cookies };
  }

  async logout(request: Request, opts: { returnTo?: string } = {}): Promise<Response> {
    try {
      return await this.doLogout(request, opts);
    } catch (e) {
      return this.routeError("logout", e, request);
    }
  }

  private async doLogout(request: Request, opts: { returnTo?: string }): Promise<Response> {
    const { session, cookies } = await this.readSession(request);
    const setCookies = this.clearSessionCookies(cookies);
    let idToken: string | null = null;
    if (session !== null) {
      idToken = session.idToken;
      if (this.options.session.store !== null) await this.options.session.store.delete(session.id);
      if (session.refreshToken !== null) {
        try {
          const meta = await this.discovery.metadata();
          if (meta.revocationEndpoint !== null) {
            const form = new URLSearchParams();
            form.set("token", session.refreshToken);
            form.set("token_type_hint", "refresh_token");
            await this.postForm(meta.revocationEndpoint, form, true);
          }
        } catch {
          // revocation failures are ignored (CONTRACT §8.2)
        }
      }
    }

    // Resolve the post-logout target against baseUrl; same-origin only.
    let postLogout = this.options.postLogoutRedirectUri;
    const returnTo = opts.returnTo ?? new URL(request.url).searchParams.get("returnTo");
    if (returnTo !== null) {
      try {
        const u = new URL(returnTo, this.options.baseUrl);
        if (u.origin === new URL(this.options.baseUrl).origin) postLogout = u.toString();
      } catch {
        // keep default
      }
    }

    let location = postLogout;
    try {
      const meta = await this.discovery.metadata();
      if (meta.endSessionEndpoint !== null && idToken !== null) {
        const target = new URL(meta.endSessionEndpoint);
        target.searchParams.set("id_token_hint", idToken);
        target.searchParams.set("client_id", this.options.clientId);
        target.searchParams.set("post_logout_redirect_uri", postLogout);
        location = target.toString();
      }
    } catch {
      // discovery down: still clear locally and send the user home
    }
    this.event("logout");
    const headers = new Headers({ location, "cache-control": "no-store" });
    for (const c of setCookies) headers.append("set-cookie", c);
    return new Response(null, { status: 302, headers });
  }

  async backchannelLogout(request: Request): Promise<Response> {
    const fail = (): Response =>
      new Response(JSON.stringify({ error: "invalid_request" }), {
        status: 400,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    const unavailable = (): Response =>
      new Response(JSON.stringify({ error: "temporarily_unavailable" }), {
        status: 503,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    try {
      const store = this.options.session.store;
      if (store === null || typeof store.deleteBy !== "function") return fail();
      let form: FormData;
      try {
        form = await request.formData();
      } catch {
        return fail();
      }
      const logoutToken = form.get("logout_token");
      if (typeof logoutToken !== "string" || logoutToken === "") return fail();
      const meta = await this.discovery.metadata();
      let payload: Awaited<ReturnType<typeof jwtVerify>>["payload"];
      try {
        ({ payload } = await jwtVerify(logoutToken, await this.keys(), {
          issuer: this.options.issuer,
          audience: this.options.clientId,
          typ: "logout+jwt",
          algorithms: [...algorithmsFor(meta.idTokenSigningAlgValues)],
          clockTolerance: this.options.clockToleranceSeconds,
          requiredClaims: ["iat", "exp", "jti", "events"],
        }));
      } catch (e) {
        // A token that fails verification is a 400; a JWKS fetch that can't
        // reach the issuer is an outage Sigilen's queue must retry (503). jose
        // surfaces fetch/timeout failures as JOSEGenericError/JWKSTimeout.
        // A fetch that rejects surfaces as a plain TypeError, not a JOSEError.
        const invalidToken = e instanceof joseErrors.JOSEError && e.code !== "ERR_JOSE_GENERIC" && e.code !== "ERR_JWKS_TIMEOUT";
        if (invalidToken) return fail();
        throw e;
      }
      const iat = payload["iat"];
      const exp = payload["exp"];
      if (typeof iat !== "number" || typeof exp !== "number") return fail();
      if (exp - iat > LOGOUT_TOKEN_MAX_LIFETIME + this.options.clockToleranceSeconds) return fail();
      const events = payload["events"];
      if (!isRecord(events) || !isRecord(events[BACKCHANNEL_EVENT])) return fail();
      if (payload["nonce"] !== undefined) return fail();
      const jti = payload["jti"];
      if (typeof jti !== "string") return fail();
      const sub = typeof payload.sub === "string" ? payload.sub : undefined;
      const sid = typeof payload["sid"] === "string" ? payload["sid"] : undefined;
      if (sub === undefined && sid === undefined) return fail();
      await store.deleteBy({ ...(sub !== undefined ? { sub } : {}), ...(sid !== undefined ? { sid } : {}) });
      // The replay check runs only after the delete succeeded: a store failure
      // must not burn the jti, and a replayed token repeats an idempotent delete.
      if (!(await this.logoutReplay.checkAndStore(jti, exp + this.options.clockToleranceSeconds))) {
        return fail();
      }
      this.event("backchannel_logout");
      return new Response(null, { status: 200, headers: { "cache-control": "no-store" } });
    } catch (e) {
      // Infra failures (discovery, JWKS fetch, store) are retryable: 503.
      if (isSigilenServerError(e) && e.status !== 503) {
        this.event("backchannel_logout_failed", e.code);
        return fail();
      }
      this.event("backchannel_logout_failed", isSigilenServerError(e) ? e.code : "temporarily_unavailable");
      return unavailable();
    }
  }

  async forRequest(request: Request): Promise<RequestAuth> {
    const { session, pendingCookies, cookies } = await this.readSession(request);
    const pending = [...pendingCookies];
    let current = session;
    if (current !== null && nowSec() - current.lastActiveAt > ROLLING_RENEW_AGE_SECONDS) {
      current = { ...current, lastActiveAt: nowSec() };
      try {
        pending.push(...(await this.writeSession(current, cookies)));
      } catch {
        // renewal failure must not break the request
      }
    }
    return new RequestAuthImpl(this, request, current, pending, cookies);
  }

  /**
   * Refresh deduplication, serialized per refresh-token lineage: concurrent callers
   * for the same grant and audience share the in-flight promise; a settled success
   * is replayed for 60 s. A caller for a different audience/scope on the same grant
   * waits for the current refresh, then refreshes its own audience on the rotated
   * grant — never spending the same refresh token twice.
   */
  private async refreshDeduped(
    refreshToken: string,
    audience: string,
    expectedSub: string,
    expectedAuthTime: number | null,
    scope: string | undefined,
    resource: string | null,
  ): Promise<RefreshResult> {
    const key = await sha256Url(refreshToken);
    const existing = this.refreshInFlight.get(key);
    if (existing !== undefined) {
      const fresh = existing.settledAt === null || nowSec() - existing.settledAt < REFRESH_RESULT_TTL_SECONDS;
      if (fresh) {
        if (existing.audience === audience && existing.scope === scope) return existing.promise;
        const result = await existing.promise; // a failed refresh rethrows here
        // The rotated grant: replay an existing entry for this audience if one
        // exists, else refresh. The alias under the rotated key may still point
        // at the entry just awaited (a different audience) — remove it so this
        // call does not replay the wrong audience.
        const rotatedKey = await sha256Url(result.refreshToken);
        if (this.refreshInFlight.get(rotatedKey) === existing) this.refreshInFlight.delete(rotatedKey);
        return this.refreshDeduped(result.refreshToken, audience, expectedSub, expectedAuthTime, scope, resource);
      }
      this.refreshInFlight.delete(key);
    }
    const entry: { promise: Promise<RefreshResult>; settledAt: number | null; audience: string; scope: string | undefined } = {
      promise: this.doRefresh(refreshToken, audience, expectedSub, expectedAuthTime, scope, resource),
      settledAt: null,
      audience,
      scope,
    };
    entry.promise.then(
      (result) => {
        entry.settledAt = nowSec();
        // A caller that already read the rotated grant (store write raced the
        // refresh) must replay the same result instead of spending the new
        // refresh token on a second rotation.
        void sha256Url(result.refreshToken).then((rotatedKey) => {
          if (rotatedKey !== key) {
            if (this.refreshInFlight.size >= 1000) {
              const oldest = this.refreshInFlight.keys().next();
              if (!oldest.done) this.refreshInFlight.delete(oldest.value);
            }
            this.refreshInFlight.set(rotatedKey, entry);
          }
        });
      },
      () => {
        this.refreshInFlight.delete(key);
      },
    );
    if (this.refreshInFlight.size >= 1000) {
      const oldest = this.refreshInFlight.keys().next();
      if (!oldest.done) this.refreshInFlight.delete(oldest.value);
    }
    this.refreshInFlight.set(key, entry);
    return entry.promise;
  }

  private async doRefresh(
    refreshToken: string,
    audience: string,
    expectedSub: string,
    expectedAuthTime: number | null,
    scope: string | undefined,
    resource: string | null,
  ): Promise<RefreshResult> {
    const meta = await this.discovery.metadata();
    const form = new URLSearchParams();
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", refreshToken);
    // resource may only narrow to what was granted at sign-in (CONTRACT §13);
    // a sign-in with no resources sends none.
    if (resource !== null) form.set("resource", resource);
    if (scope !== undefined) form.set("scope", scope);
    const { status, body } = await this.postForm(meta.tokenEndpoint, form);
    if (status !== 200) {
      const code = serverErrorCode(body["error"], status >= 500 ? "network_error" : "invalid_request");
      const desc = sanitizeDescription(body["error_description"]);
      throw new SigilenServerError(code, code === "network_error" ? 503 : 400, desc !== "" ? desc : "Token refresh failed.");
    }
    const newRefresh = body["refresh_token"];
    if (typeof newRefresh !== "string" || newRefresh === "") {
      throw new SigilenServerError("invalid_grant", 400, "The grant is no longer valid.");
    }
    const accessToken = typeof body["access_token"] === "string" ? body["access_token"] : null;
    const expiresIn = body["expires_in"];
    if (accessToken !== null && (typeof expiresIn !== "number" || typeof body.token_type !== "string" || body.token_type.toLowerCase() !== this.sender.type.toLowerCase())) {
      throw new SigilenServerError("invalid_token", 400, "The token response was refused.");
    }
    const responseScope = typeof body["scope"] === "string" ? body["scope"] : null;
    let idToken: string | null = null;
    if (typeof body["id_token"] === "string") {
      await verifyIdToken(body["id_token"], await this.keys(), {
        issuer: this.options.issuer,
        clientId: this.options.clientId,
        now: new Date(),
        clockToleranceSeconds: this.options.clockToleranceSeconds,
        algorithms: algorithmsFor(meta.idTokenSigningAlgValues),
        expectedSub,
        expectedAuthTime,
      });
      idToken = body["id_token"];
    }
    this.event("token_refreshed");
    return {
      refreshToken: newRefresh,
      authorizationDetails: body.authorization_details === undefined ? undefined : details(body.authorization_details),
      accessToken,
      expiresAt: accessToken !== null && typeof expiresIn === "number" ? nowSec() + expiresIn : null,
      scope: responseScope,
      idToken,
    };
  }

  /** Internal: used by RequestAuthImpl. */
  _refresh(
    refreshToken: string,
    audience: string,
    expectedSub: string,
    expectedAuthTime: number | null,
    scope: string | undefined,
    resource: string | null,
  ): Promise<RefreshResult> {
    return this.refreshDeduped(refreshToken, audience, expectedSub, expectedAuthTime, scope, resource);
  }

  _writeSession(session: StoredSession, requestCookies: Map<string, string>): Promise<string[]> {
    return this.writeSession(session, requestCookies);
  }

  _clearSessionCookies(requestCookies: Map<string, string>): string[] {
    return this.clearSessionCookies(requestCookies);
  }

  get _store(): import("./session.js").SessionStore | null {
    return this.options.session.store;
  }
}

class RequestAuthImpl implements RequestAuth {
  constructor(
    private readonly server: SigilenServer,
    private readonly request: Request,
    private sessionData: StoredSession | null,
    private readonly pending: string[],
    private readonly requestCookies: Map<string, string>,
  ) {}

  get user(): UserClaims | null {
    return this.sessionData?.user ?? null;
  }

  get isAuthenticated(): boolean {
    return this.sessionData !== null;
  }

  get session(): RequestAuth["session"] {
    const s = this.sessionData;
    if (s === null) return null;
    return {
      expiresAt: Math.min(s.lastActiveAt + this.server.options.session.rollingSeconds, s.createdAt + this.server.options.session.absoluteSeconds),
      authTime: s.authTime,
      organization: organizationFromClaims(s.user),
    };
  }

  setCookieHeaders(): readonly string[] {
    return this.pending;
  }

  commit(response: Response): Response {
    const out = new Response(response.body, response);
    for (const c of this.pending) out.headers.append("set-cookie", c);
    return out;
  }

  private async clearSession(): Promise<void> {
    this.pushCookies(this.server._clearSessionCookies(this.requestCookies));
    if (this.sessionData !== null && this.server._store !== null) {
      await this.server._store.delete(this.sessionData.id);
    }
    this.sessionData = null;
  }

  /** Appends Set-Cookie values, replacing a pending entry with the same cookie name. */
  private pushCookies(newOnes: readonly string[]): void {
    for (const c of newOnes) {
      const name = c.slice(0, c.indexOf("="));
      const idx = this.pending.findIndex((p) => p.slice(0, p.indexOf("=")) === name);
      if (idx >= 0) this.pending.splice(idx, 1, c);
      else this.pending.push(c);
    }
  }

  async getAccessToken(options: { resource?: string; scope?: string } = {}): Promise<AccessTokenResult> {
    const s = this.sessionData;
    if (s === null) throw new SigilenServerError("login_required", 401, "Sign-in is required.");

    let audience: string;
    if (options.resource !== undefined) {
      if (!s.resources.includes(options.resource)) {
        throw new SigilenServerError("invalid_target", 400, "The resource was not granted at sign-in.");
      }
      audience = options.resource;
    } else {
      audience = s.resources[0] ?? this.server.options.issuer;
    }

    const now = nowSec();
    const entry = s.accessTokens.find((t) => t.audience === audience);
    if (entry !== undefined && entry.expiresAt - REFRESH_MARGIN_SECONDS > now) {
      return this.server.sender.bind(audience, entry.token, entry.expiresAt, entry.scope, entry.authorizationDetails);
    }
    if (s.refreshToken === null) {
      throw new SigilenServerError("login_required", 401, "Sign-in is required.");
    }

    let result: RefreshResult;
    try {
      result = await this.server._refresh(s.refreshToken, audience, s.sub, s.authTime, options.scope, s.resources.length > 0 ? audience : null);
    } catch (e) {
      const err = isSigilenServerError(e) ? e : networkError(e);
      if (CLEAR_SESSION_CODES.has(err.code)) await this.clearSession();
      this.server.options.onEvent?.({ event: "token_refresh_failed", code: err.code });
      throw err;
    }

    // Apply onto the latest session: a concurrent refresh for another audience
    // may already have rotated the grant and stored its own token.
    const latest = this.sessionData ?? s;
    let accessTokens = latest.accessTokens.filter((t) => t.audience !== audience);
    if (result.accessToken !== null && result.expiresAt !== null) {
      accessTokens = [...accessTokens, { audience, token: result.accessToken, expiresAt: result.expiresAt, scope: result.scope ?? "", authorizationDetails: result.authorizationDetails }];
    }
    this.sessionData = {
      ...latest,
      refreshToken: result.refreshToken,
      accessTokens,
      lastActiveAt: nowSec(),
      ...(result.idToken !== null ? { idToken: result.idToken } : {}),
    };
    this.pushCookies(await this.server._writeSession(this.sessionData, this.requestCookies));

    if (result.accessToken === null || result.expiresAt === null) {
      throw new SigilenServerError("login_required", 401, "Sign-in is required for this resource.");
    }
    return this.server.sender.bind(audience, result.accessToken, result.expiresAt, result.scope ?? "", result.authorizationDetails);
  }
}

export function createSigilenServer(options: SigilenServerOptions): SigilenServer {
  return new SigilenServer(options);
}
