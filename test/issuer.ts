import { SignJWT, calculateJwkThumbprint, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, type JWK, type JWTPayload } from "jose";

export const ISSUER = "https://acme.sigilen.example";
export const BASE_URL = "https://app.example.com";
export const CLIENT_ID = "test-client";
export const CLIENT_SECRET = "test-secret-0123456789abcdef0123456789";
export const SESSION_SECRET = "session-secret-0123456789abcdef0123456789";

export interface RecordedRequest {
  readonly url: string;
  readonly method: string;
  readonly form: URLSearchParams | null;
  readonly authorization: string | null;
}

interface CodeGrant {
  params: URLSearchParams;
  nonce: string;
}

interface RefreshGrant {
  sub: string;
  authTime: number | null;
  sid: string | null;
  resources: string[];
  scope: string;
  spent: boolean;
  revoked: boolean;
  nextIdToken: Record<string, unknown> | null;
}

export class FakeIssuer {
  readonly issuer = ISSUER;
  readonly clientId = CLIENT_ID;
  readonly clientSecret = CLIENT_SECRET;
  es256!: { publicJwk: JWK; privateJwk: JWK };
  rs256!: { publicJwk: JWK; privateJwk: JWK };
  clientKeys!: { publicJwk: JWK; privateJwk: JWK };
  readonly requests: RecordedRequest[] = [];
  readonly parRequests = new Map<string, URLSearchParams>();
  private readonly codes = new Map<string, CodeGrant>();
  private readonly grants = new Map<string, RefreshGrant>();
  private readonly seenJtis = new Set<string>();
  readonly revokedTokens: string[] = [];
  discoveryDown = false;
  tokenDown = false;
  jwksDown = false;
  /** Makes the JWKS fetch reject, like a network failure. */
  jwksUnreachable = false;
  parDown = false;
  noAccessTokenOnRefresh = false;
  revokeDown = false;
  requirePar = false;
  nextExpiresIn = 3600;
  mintAccessTokenOnCodeExchange = true;
  /** Overrides merged into the next code-exchange ID token (consumed once). */
  nextCodeIdToken: Record<string, unknown> | null = null;
  /** Key/kid used for the next code-exchange ID token. */
  codeIdTokenKey: "es256" | "rs256" = "es256";
  codeIdTokenKid: string | null = null;

  static async create(): Promise<FakeIssuer> {
    const f = new FakeIssuer();
    const es = await generateKeyPair("ES256", { extractable: true });
    const rs = await generateKeyPair("RS256", { extractable: true });
    const ck = await generateKeyPair("ES256", { extractable: true });
    f.es256 = { publicJwk: await exportJWK(es.publicKey), privateJwk: await exportJWK(es.privateKey) };
    f.rs256 = { publicJwk: await exportJWK(rs.publicKey), privateJwk: await exportJWK(rs.privateKey) };
    f.clientKeys = { publicJwk: await exportJWK(ck.publicKey), privateJwk: await exportJWK(ck.privateKey) };
    f.es256.publicJwk.kid = "es256-1";
    f.es256.publicJwk.alg = "ES256";
    f.rs256.publicJwk.kid = "rs256-1";
    f.rs256.publicJwk.alg = "RS256";
    f.clientKeys.publicJwk.kid = "client-1";
    return f;
  }

  count(path: string): number {
    return this.requests.filter((r) => new URL(r.url).pathname === path).length;
  }

  private jwks(): { keys: JWK[] } {
    return { keys: [this.es256.publicJwk, this.rs256.publicJwk] };
  }

  discoveryDocument(): Record<string, unknown> {
    return {
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      jwks_uri: `${ISSUER}/jwks`,
      pushed_authorization_request_endpoint: `${ISSUER}/par`,
      end_session_endpoint: `${ISSUER}/logout`,
      revocation_endpoint: `${ISSUER}/revoke`,
      backchannel_logout_supported: true,
      authorization_response_iss_parameter_supported: true,
      require_pushed_authorization_requests: this.requirePar,
      id_token_signing_alg_values_supported: ["ES256", "RS256", "PS256"],
    };
  }

  private async verifyClientAuth(form: URLSearchParams, authorization: string | null): Promise<string | null> {
    if (authorization?.startsWith("Basic ")) {
      const decoded = atob(authorization.slice(6));
      const colon = decoded.indexOf(":");
      const id = decodeURIComponent(decoded.slice(0, colon));
      const secret = decodeURIComponent(decoded.slice(colon + 1));
      if (id === this.clientId && secret === this.clientSecret) return null;
      return "invalid_client";
    }
    const assertion = form.get("client_assertion");
    if (form.get("client_assertion_type") === "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" && assertion !== null) {
      try {
        const { payload } = await jwtVerify(assertion, createLocalJWKSet({ keys: [this.clientKeys.publicJwk] }), {
          issuer: this.clientId,
          subject: this.clientId,
          audience: this.issuer,
          requiredClaims: ["jti", "exp", "iat"],
          maxTokenAge: "60s",
        });
        const jti = payload["jti"];
        if (typeof jti !== "string" || this.seenJtis.has(jti)) return "invalid_client";
        this.seenJtis.add(jti);
        return form.get("client_id") === this.clientId ? null : "invalid_client";
      } catch {
        return "invalid_client";
      }
    }
    return "invalid_client";
  }

  /** The injected fetch used by the SDK under test. Routes by pathname. */
  fetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
    const method = init?.method ?? "GET";
    let form: URLSearchParams | null = null;
    if (typeof init?.body === "string") form = new URLSearchParams(init.body);
    else if (init?.body instanceof URLSearchParams) form = init.body;
    const authorization =
      init?.headers instanceof Headers ? init.headers.get("authorization") : null;
    this.requests.push({ url: url.toString(), method, form, authorization });

    const json = (body: unknown, status = 200): Response =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

    switch (url.pathname) {
      case "/.well-known/openid-configuration":
        return this.discoveryDown ? new Response("down", { status: 503 }) : json(this.discoveryDocument());
      case "/jwks":
        if (this.jwksUnreachable) throw new TypeError("fetch failed");
        return this.jwksDown ? new Response("down", { status: 503 }) : json(this.jwks());
      case "/par": {
        if (this.parDown) return new Response("down", { status: 503 });
        if (form === null) return json({ error: "invalid_request" }, 400);
        const authError = await this.verifyClientAuth(form, authorization);
        if (authError !== null) return json({ error: authError }, 401);
        const requestUri = `urn:ietf:params:oauth:request_uri:${crypto.randomUUID()}`;
        this.parRequests.set(requestUri, form);
        return json({ request_uri: requestUri, expires_in: 90 }, 201);
      }
      case "/token": {
        if (this.tokenDown) return new Response("down", { status: 503 });
        if (form === null) return json({ error: "invalid_request" }, 400);
        const authError = await this.verifyClientAuth(form, authorization);
        if (authError !== null) return json({ error: authError }, 401);
        const grantType = form.get("grant_type");
        if (grantType === "authorization_code") return this.exchangeCode(form);
        if (grantType === "refresh_token") return this.refresh(form);
        return json({ error: "unsupported_grant_type" }, 400);
      }
      case "/revoke": {
        if (this.revokeDown) return new Response("down", { status: 503 });
        if (form === null) return json({ error: "invalid_request" }, 400);
        const authError = await this.verifyClientAuth(form, authorization);
        if (authError !== null) return json({ error: authError }, 401);
        const token = form.get("token");
        if (token !== null) this.revokedTokens.push(token);
        return new Response(null, { status: 200 });
      }
      case "/logout":
        return new Response(null, { status: 302, headers: { location: BASE_URL + "/" } });
      default:
        return new Response("not found", { status: 404 });
    }
  };

  /** Given an authorize URL (or a PAR-only authorize URL), run the consent and return the app callback URL. */
  async completeSignIn(
    authorizeLocation: string,
    claims: { sub?: string; authTime?: number; sid?: string; user?: Record<string, unknown> } = {},
  ): Promise<string> {
    const url = new URL(authorizeLocation);
    let params = url.searchParams;
    const requestUri = params.get("request_uri");
    if (requestUri !== null) {
      const stored = this.parRequests.get(requestUri);
      if (stored === undefined) throw new Error("unknown request_uri");
      params = stored;
    }
    const state = params.get("state");
    const redirectUri = params.get("redirect_uri");
    const nonce = params.get("nonce");
    const challenge = params.get("code_challenge");
    if (state === null || redirectUri === null || nonce === null || challenge === null) {
      throw new Error("authorize params incomplete");
    }
    const code = `code_${crypto.randomUUID()}`;
    this.codes.set(code, { params: new URLSearchParams(params), nonce });
    const cb = new URL(redirectUri);
    cb.searchParams.set("code", code);
    cb.searchParams.set("state", state);
    cb.searchParams.set("iss", this.issuer);
    this.pendingClaims = claims;
    this.pendingCode = code;
    return cb.toString();
  }

  pendingClaims: { sub?: string; authTime?: number; sid?: string; user?: Record<string, unknown> } = {};
  private pendingCode = "";

  async signJwt(claims: JWTPayload, key: "es256" | "rs256" | "client" = "es256", typ = "JWT", kid?: string): Promise<string> {
    const pair = key === "client" ? this.clientKeys : this[key];
    const { privateJwk, publicJwk } = pair;
    const { importJWK } = await import("jose");
    const alg = key === "rs256" ? "RS256" : "ES256";
    const pk = await importJWK(privateJwk, alg);
    return new SignJWT(claims)
      .setProtectedHeader({ alg, typ, kid: kid ?? publicJwk.kid ?? "" })
      .sign(pk);
  }

  private async exchangeCode(form: URLSearchParams): Promise<Response> {
    const code = form.get("code") ?? "";
    const grant = this.codes.get(code);
    const json = (body: unknown, status = 200): Response =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (grant === undefined) return json({ error: "invalid_grant" }, 400);
    this.codes.delete(code);
    if (form.get("redirect_uri") !== grant.params.get("redirect_uri")) return json({ error: "invalid_grant" }, 400);
    const verifier = form.get("code_verifier") ?? "";
    const expected = await sha256b64u(verifier);
    if (expected !== grant.params.get("code_challenge")) return json({ error: "invalid_grant" }, 400);
    if (form.get("code_challenge_method") !== undefined) {
      // SDK does not resend the challenge
    }

    const claims = this.pendingClaims;
    this.pendingClaims = {};
    const sub = claims.sub ?? "user_1";
    const authTime = claims.authTime ?? Math.floor(Date.now() / 1000);
    const sid = claims.sid ?? "sid_1";
    const resources = grant.params.getAll("resource");
    const scope = grant.params.get("scope") ?? "openid";

    const now = Math.floor(Date.now() / 1000);
    const audience = resources.length === 1 ? resources[0]! : resources.length === 0 ? this.issuer : resources;
    const accessToken = this.mintAccessTokenOnCodeExchange
      ? await this.signJwt(
          {
            iss: this.issuer,
            sub,
            aud: audience,
            client_id: this.clientId,
            scope,
            jti: crypto.randomUUID(),
            iat: now,
            exp: now + this.nextExpiresIn,
          },
          "es256",
          "at+jwt",
        )
      : null;

    const idClaims: Record<string, unknown> = {
      iss: this.issuer,
      sub,
      aud: this.clientId,
      nonce: grant.nonce,
      auth_time: authTime,
      sid,
      name: "Test User",
      email: "test@example.com",
      ...claims.user,
    };
    if (accessToken !== null) {
      idClaims["at_hash"] = await atHash(accessToken);
    }
    const idToken = await this.signJwt({ ...(idClaims as JWTPayload), ...(this.nextCodeIdToken ?? {}) }, this.codeIdTokenKey, "JWT", this.codeIdTokenKid ?? undefined);
    this.nextCodeIdToken = null;

    const refreshToken = `rt_${crypto.randomUUID()}`;
    this.grants.set(refreshToken, {
      sub,
      authTime,
      sid,
      resources,
      scope,
      spent: false,
      revoked: false,
      nextIdToken: null,
    });

    return json({
      token_type: "Bearer",
      ...(accessToken !== null ? { access_token: accessToken } : {}),
      id_token: idToken,
      refresh_token: refreshToken,
      expires_in: this.nextExpiresIn,
      scope,
    });
  }

  private async refresh(form: URLSearchParams): Promise<Response> {
    const json = (body: unknown, status = 200): Response =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    const token = form.get("refresh_token") ?? "";
    const grant = this.grants.get(token);
    if (grant === undefined || grant.spent || grant.revoked) {
      // Reusing a spent token revokes the grant.
      if (grant !== undefined) grant.revoked = true;
      return json({ error: "invalid_grant", error_description: "refresh token spent" }, 400);
    }
    const resource = form.get("resource");
    if (resource !== null) {
      const granted = grant.resources.includes(resource) || (grant.resources.length === 0 && resource === this.issuer);
      if (!granted) return json({ error: "invalid_target" }, 400); // token NOT spent
    }
    grant.spent = true;
    const newRefresh = `rt_${crypto.randomUUID()}`;
    this.grants.set(newRefresh, { ...grant, spent: false });

    const now = Math.floor(Date.now() / 1000);
    const audience = resource ?? (grant.resources.length === 1 ? grant.resources[0]! : this.issuer);
    const body: Record<string, unknown> = {
      token_type: "Bearer",
      refresh_token: newRefresh,
      scope: grant.scope,
    };
    if (resource !== null && !this.noAccessTokenOnRefresh) {
      body["access_token"] = await this.signJwt(
        {
          iss: this.issuer,
          sub: grant.sub,
          aud: audience,
          client_id: this.clientId,
          scope: grant.scope,
          jti: crypto.randomUUID(),
          iat: now,
          exp: now + this.nextExpiresIn,
        },
        "es256",
        "at+jwt",
      );
      body["expires_in"] = this.nextExpiresIn;
      body["id_token"] = await this.signJwt(
        {
          iss: this.issuer,
          sub: grant.sub,
          aud: this.clientId,
          auth_time: grant.authTime,
          sid: grant.sid,
          iat: now,
          exp: now + 300,
          ...(grant.nextIdToken ?? {}),
        },
        "es256",
      );
    }
    return json(body);
  }

  setNextIdTokenClaims(claims: Record<string, unknown>): void {
    for (const grant of this.grants.values()) grant.nextIdToken = claims;
  }

  async mintLogoutToken(claims: Record<string, unknown> = {}, opts: { key?: "es256" | "rs256" | "client"; typ?: string } = {}): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return this.signJwt(
      {
        iss: this.issuer,
        aud: this.clientId,
        sub: "user_1",
        iat: now,
        exp: now + 120,
        jti: crypto.randomUUID(),
        events: { "http://schemas.openid.net/event/backchannel-logout": {} },
        ...claims,
      } as JWTPayload,
      opts.key ?? "es256",
      opts.typ ?? "logout+jwt",
    );
  }
}

async function sha256b64u(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Buffer.from(digest).toString("base64url");
}

async function atHash(accessToken: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken));
  return Buffer.from(digest).subarray(0, 16).toString("base64url");
}

/** Collects `name=value` pairs from a response's Set-Cookie headers into a Cookie header value. */
export function cookieJar(res: Response, existing = ""): string {
  const parts = existing === "" ? [] : existing.split("; ").filter((p) => p !== "");
  const byName = new Map<string, string>();
  for (const p of parts) {
    const eq = p.indexOf("=");
    if (eq > 0) byName.set(p.slice(0, eq), p.slice(eq + 1));
  }
  for (const sc of res.headers.getSetCookie()) {
    const [pair] = sc.split(";");
    const eq = (pair ?? "").indexOf("=");
    if (pair === undefined || eq <= 0) continue;
    const name = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    if (value === "" || /Max-Age=0/i.test(sc)) byName.delete(name);
    else byName.set(name, value);
  }
  return [...byName.entries()].map(([n, v]) => `${n}=${v}`).join("; ");
}

export function setCookieNames(res: Response): string[] {
  return res.headers.getSetCookie().map((c) => c.split("=")[0] ?? "");
}
