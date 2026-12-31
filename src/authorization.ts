import { calculateJwkThumbprint, exportJWK, jwtVerify, SignJWT, type JWTVerifyGetKey } from "jose";
import { isRecord, randomUrlSafe, sha256Url } from "./crypto.js";
import { networkError, SigilenServerError } from "./errors.js";
import type { NormalizedOptions } from "./config.js";

export type AuthorizationDetail = { readonly type: string; readonly [field: string]: unknown };
export type ResponseMode = "query" | "query.jwt" | "form_post.jwt";
export interface AuthorizationOptions {
  readonly dpopKey?: CryptoKeyPair;
  readonly jar?: { readonly key: CryptoKey; readonly kid: string };
  readonly responseMode?: ResponseMode;
}

export function invalid(): never {
  throw new SigilenServerError("invalid_request", 400, "Invalid authorization parameters.");
}

export function details(value: unknown): AuthorizationDetail[] {
  if (!Array.isArray(value) || !value.length) invalid();
  return value.map((item: unknown) => {
    if (!isRecord(item) || typeof item.type !== "string" || !item.type.trim()) invalid();
    return { ...item, type: item.type };
  });
}

export async function requestObject(params: URLSearchParams, options: NormalizedOptions) {
  const jar = options.jar;
  if (!jar) return params;
  const claims: Record<string, unknown> = Object.fromEntries(params);
  if (params.getAll("resource").length > 1) claims.resource = params.getAll("resource");
  if (params.has("max_age")) claims.max_age = Number(params.get("max_age"));
  if (params.has("authorization_details")) claims.authorization_details = details(JSON.parse(params.get("authorization_details") ?? ""));
  const request = await new SignJWT(claims)
    .setProtectedHeader({ alg: "ES256", typ: "oauth-authz-req+jwt", kid: jar.kid })
    .setIssuer(options.clientId)
    .setAudience(options.issuer)
    .setJti(randomUrlSafe())
    .setIssuedAt()
    .setExpirationTime("60s")
    .sign(jar.key);
  const form = new URLSearchParams({ client_id: options.clientId, request });
  // Sigilen PAR parses the form value separately from the structured JAR claim.
  if (claims.authorization_details) form.set("authorization_details", JSON.stringify(claims.authorization_details));
  return form;
}

export async function signedResponse(request: Request, options: NormalizedOptions, keys: JWTVerifyGetKey) {
  const url = new URL(request.url);
  let params = url.searchParams;
  if (options.responseMode === "form_post.jwt") {
    if (
      request.method !== "POST" ||
      params.size ||
      request.headers.get("content-type")?.split(";")[0] !== "application/x-www-form-urlencoded"
    )
      invalid();
    params = new URLSearchParams(await request.text());
  } else if (request.method !== "GET") invalid();
  const response = params.get("response");
  if (!response || params.size !== 1) invalid();
  const { payload } = await jwtVerify(response, keys, {
    algorithms: ["ES256"],
    typ: "oauth-authz-res+jwt",
    issuer: options.issuer,
    audience: options.clientId,
    requiredClaims: ["exp", "state"],
  });
  if (
    payload.aud !== options.clientId ||
    typeof payload.state !== "string" ||
    !payload.state ||
    (payload.code === undefined) === (payload.error === undefined)
  )
    invalid();
  url.search = "";
  for (const key of ["iss", "state", "code", "error"]) {
    const value = payload[key];
    if (value === undefined) continue;
    if (typeof value !== "string" || !value) invalid();
    url.searchParams.set(key, value);
  }
  return new Request(url, { headers: { cookie: request.headers.get("cookie") ?? "" } });
}

/** One proof key per configured confidential client. Never serialize the key into a transaction or a session. */
export class Sender {
  private readonly nonces = new Map<string, string>();
  private readonly publicKey;
  constructor(private readonly options: NormalizedOptions) {
    this.publicKey = options.dpopKey && exportJWK(options.dpopKey.publicKey);
  }

  async thumbprint() {
    return this.publicKey ? calculateJwkThumbprint(await this.publicKey) : undefined;
  }

  get type(): "Bearer" | "DPoP" {
    return this.options.dpopKey ? "DPoP" : "Bearer";
  }

  private async proof(url: URL, method: string, accessToken?: string) {
    if (!this.options.dpopKey || !this.publicKey) invalid();
    const nonce = this.nonces.get(url.origin);
    return new SignJWT({
      htm: method.toUpperCase(),
      htu: url.origin + url.pathname,
      ...(nonce && { nonce }),
      ...(accessToken && { ath: await sha256Url(accessToken) }),
    })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: await this.publicKey })
      .setIssuedAt()
      .setJti(randomUrlSafe())
      .sign(this.options.dpopKey.privateKey);
  }

  async send(url: URL, init: RequestInit, token?: string, authenticate?: (headers: Headers) => Promise<void>) {
    for (let attempt = 0; ; attempt++) {
      const headers = new Headers(init.headers);
      await authenticate?.(headers);
      if (token) headers.set("authorization", `${this.type} ${token}`);
      if (this.publicKey) headers.set("dpop", await this.proof(url, init.method ?? "GET", token));
      const timeout = AbortSignal.timeout(this.options.timeoutMs);
      let response: Response;
      try {
        response = await this.options.fetch(url.href, {
          ...init,
          headers,
          redirect: "manual",
          credentials: "omit",
          cache: "no-store",
          signal: init.signal ? AbortSignal.any([init.signal, timeout]) : timeout,
        });
      } catch (error) {
        throw networkError(error);
      }
      const nonce = response.headers.get("dpop-nonce");
      if (!this.publicKey || !nonce || nonce.length > 1024) return response;
      this.nonces.set(url.origin, nonce);
      if (attempt || init.body instanceof ReadableStream) return response;
      if (token) {
        if (response.status !== 401 || !/^DPoP\s+.*\berror="use_dpop_nonce"/i.test(response.headers.get("www-authenticate") ?? ""))
          return response;
      } else {
        if (response.status !== 400) return response;
        const body: unknown = await response
          .clone()
          .json()
          .catch(() => null);
        if (!isRecord(body) || body.error !== "use_dpop_nonce") return response;
      }
      await response.body?.cancel();
    }
  }

  bind(audience: string, accessToken: string, expiresAt: number, scope: string, authorizationDetails?: readonly AuthorizationDetail[]) {
    return {
      accessToken,
      expiresAt,
      scope,
      tokenType: this.type,
      ...(authorizationDetails && { authorizationDetails }),
      fetch: async (input: string | URL, init: RequestInit = {}) => {
        const url = new URL(input);
        const headers = new Headers(init.headers);
        if (
          !URL.canParse(audience) ||
          // The issuer configuration permits HTTP only on loopback, for local account and UserInfo endpoints.
          (url.protocol !== "https:" && url.origin !== this.options.issuerUrl.origin) ||
          url.origin !== new URL(audience).origin ||
          url.username ||
          url.password ||
          url.hash ||
          headers.has("cookie") ||
          headers.has("authorization") ||
          headers.has("dpop") ||
          headers.has("host") ||
          Date.now() >= expiresAt * 1000
        )
          invalid();
        return this.send(url, init, accessToken);
      },
    };
  }
}
