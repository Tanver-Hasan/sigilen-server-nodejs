import { createServer, type Server } from "node:http";
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, type JWTPayload } from "jose";

export const AS_PORT = 31_201;
export const API_PORT = 31_202;

export interface FakeAs {
  readonly url: string; // http://127.0.0.1:PORT
  readonly clientId: string;
  readonly clientSecret: string;
  readonly audience: string;
  readonly parBodies: URLSearchParams[];
  refreshCount(): number;
  discoveryCount(): number;
  revokeCount(): number;
  logoutCalls(): number;
  mintLogoutToken(claims?: Record<string, unknown>): Promise<string>;
  close(): Promise<void>;
}

interface Grant {
  sub: string;
  authTime: number;
  sid: string;
  resources: string[];
  scope: string;
  spent: boolean;
}

export async function startFakeAs(): Promise<FakeAs> {
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  publicJwk.kid = "as-1";
  publicJwk.alg = "ES256";
  const clientPair = await generateKeyPair("ES256", { extractable: true });
  const clientPublicJwk = await exportJWK(clientPair.publicKey);
  clientPublicJwk.kid = "client-1";
  const issuer = `http://127.0.0.1:${AS_PORT}`;
  const clientId = "e2e-client";
  const clientSecret = "e2e-secret-0123456789abcdef0123456789";
  const audience = "https://api.example.com/orders";
  const expiresIn = 30; // short-lived: every getAccessToken past the 60 s margin refreshes // short, so refresh paths are exercised

  const parRequests = new Map<string, URLSearchParams>();
  const codes = new Map<string, { params: URLSearchParams; sub: string; authTime: number; sid: string }>();
  const grants = new Map<string, Grant>();
  const parBodies: URLSearchParams[] = [];
  const revoked: string[] = [];
  let refreshCalls = 0;
  let discoveryCalls = 0;
  let logoutCalls = 0;

  const sign = (claims: JWTPayload, typ = "at+jwt"): Promise<string> =>
    new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ, kid: "as-1" }).sign(privateKey);

  async function b64uSha256(text: string): Promise<string> {
    const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
    return Buffer.from(d).toString("base64url");
  }

  const server: Server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", issuer);
      const json = (body: unknown, status = 200): void => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      const readForm = async (): Promise<URLSearchParams> => {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(c as Buffer);
        return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
      };
      const checkClientAuth = async (form: URLSearchParams): Promise<boolean> => {
        const auth = req.headers["authorization"];
        if (typeof auth === "string" && auth.startsWith("Basic ")) {
          const decoded = Buffer.from(auth.slice(6), "base64").toString();
          const colon = decoded.indexOf(":");
          return decodeURIComponent(decoded.slice(0, colon)) === clientId && decodeURIComponent(decoded.slice(colon + 1)) === clientSecret;
        }
        const assertion = form.get("client_assertion");
        if (assertion !== null) {
          try {
            await jwtVerify(assertion, createLocalJWKSet({ keys: [clientPublicJwk] }), {
              issuer: clientId,
              subject: clientId,
              audience: issuer,
              requiredClaims: ["jti", "exp", "iat"],
            });
            return form.get("client_id") === clientId;
          } catch {
            return false;
          }
        }
        return false;
      };

      switch (url.pathname) {
        case "/.well-known/openid-configuration":
          discoveryCalls++;
          return json({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            pushed_authorization_request_endpoint: `${issuer}/par`,
            end_session_endpoint: `${issuer}/logout`,
            revocation_endpoint: `${issuer}/revoke`,
            backchannel_logout_supported: true,
            authorization_response_iss_parameter_supported: true,
            id_token_signing_alg_values_supported: ["ES256", "RS256", "PS256"],
          });
        case "/jwks":
          return json({ keys: [publicJwk] });
        case "/par": {
          const form = await readForm();
          parBodies.push(form);
          if (!(await checkClientAuth(form))) return json({ error: "invalid_client" }, 401);
          const requestUri = `urn:ietf:params:oauth:request_uri:${crypto.randomUUID()}`;
          parRequests.set(requestUri, form);
          return json({ request_uri: requestUri, expires_in: 90 }, 201);
        }
        case "/authorize": {
          // auto-approve
          let params = url.searchParams;
          const requestUri = params.get("request_uri");
          if (requestUri !== null) {
            const stored = parRequests.get(requestUri);
            if (stored === undefined) {
              res.writeHead(400);
              return res.end("unknown request_uri");
            }
            params = stored;
          }
          const redirectUri = params.get("redirect_uri") ?? "";
          const state = params.get("state") ?? "";
          const code = `code_${crypto.randomUUID()}`;
          codes.set(code, { params, sub: "user_e2e", authTime: Math.floor(Date.now() / 1000), sid: `sid_${crypto.randomUUID()}` });
          const cb = new URL(redirectUri);
          cb.searchParams.set("code", code);
          cb.searchParams.set("state", state);
          cb.searchParams.set("iss", issuer);
          res.writeHead(302, { location: cb.toString() });
          return res.end();
        }
        case "/token": {
          const form = await readForm();
          if (!(await checkClientAuth(form))) return json({ error: "invalid_client" }, 401);
          const grantType = form.get("grant_type");
          const now = Math.floor(Date.now() / 1000);
          if (grantType === "authorization_code") {
            const code = codes.get(form.get("code") ?? "");
            if (code === undefined) return json({ error: "invalid_grant" }, 400);
            codes.delete(form.get("code") ?? "");
            if (form.get("redirect_uri") !== code.params.get("redirect_uri")) return json({ error: "invalid_grant" }, 400);
            const expected = await b64uSha256(form.get("code_verifier") ?? "");
            if (expected !== code.params.get("code_challenge")) return json({ error: "invalid_grant" }, 400);
            const resources = code.params.getAll("resource");
            const scope = code.params.get("scope") ?? "openid";
            const aud = resources.length === 1 ? resources[0]! : resources.length === 0 ? issuer : resources;
            const accessToken = await sign({
              iss: issuer, sub: code.sub, aud, client_id: clientId, scope, jti: crypto.randomUUID(), iat: now, exp: now + expiresIn,
            });
            const atHash = Buffer.from((await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken)))).subarray(0, 16).toString("base64url");
            const idToken = await sign(
              {
                iss: issuer, sub: code.sub, aud: clientId, nonce: code.params.get("nonce") ?? "",
                auth_time: code.authTime, sid: code.sid, at_hash: atHash,
                name: "E2E User", email: "e2e@example.com", iat: now, exp: now + 300,
              },
              "JWT",
            );
            const rt = `rt_${crypto.randomUUID()}`;
            grants.set(rt, { sub: code.sub, authTime: code.authTime, sid: code.sid, resources, scope, spent: false });
            return json({ token_type: "Bearer", access_token: accessToken, id_token: idToken, refresh_token: rt, expires_in: expiresIn, scope });
          }
          if (grantType === "refresh_token") {
            refreshCalls++;
            const grant = grants.get(form.get("refresh_token") ?? "");
            if (grant === undefined || grant.spent) {
              if (grant !== undefined) grant.spent = true;
              return json({ error: "invalid_grant" }, 400);
            }
            const resource = form.get("resource");
            if (resource !== null && !grant.resources.includes(resource) && !(grant.resources.length === 0 && resource === issuer)) {
              return json({ error: "invalid_target" }, 400);
            }
            grant.spent = true;
            const newRt = `rt_${crypto.randomUUID()}`;
            grants.set(newRt, { ...grant, spent: false });
            const accessToken = await sign({
              iss: issuer, sub: grant.sub, aud: resource ?? issuer, client_id: clientId, scope: grant.scope,
              jti: crypto.randomUUID(), iat: now, exp: now + expiresIn,
            });
            const idToken = await sign(
              { iss: issuer, sub: grant.sub, aud: clientId, auth_time: grant.authTime, sid: grant.sid, iat: now, exp: now + 300 },
              "JWT",
            );
            return json({ token_type: "Bearer", access_token: accessToken, id_token: idToken, refresh_token: newRt, expires_in: expiresIn, scope: grant.scope });
          }
          return json({ error: "unsupported_grant_type" }, 400);
        }
        case "/revoke": {
          const form = await readForm();
          if (!(await checkClientAuth(form))) return json({ error: "invalid_client" }, 401);
          const token = form.get("token");
          if (token !== null) revoked.push(token);
          res.writeHead(200);
          return res.end();
        }
        case "/logout": {
          logoutCalls++;
          const target = url.searchParams.get("post_logout_redirect_uri") ?? "http://127.0.0.1/";
          res.writeHead(302, { location: target });
          return res.end();
        }
        default:
          res.writeHead(404);
          return res.end();
      }
    })().catch((e: unknown) => {
      res.writeHead(500);
      res.end(String(e));
    });
  });
  await new Promise<void>((r) => server.listen(AS_PORT, "127.0.0.1", r));

  return {
    url: issuer,
    clientId,
    clientSecret,
    audience,
    parBodies,
    refreshCount: () => refreshCalls,
    discoveryCount: () => discoveryCalls,
    revokeCount: () => revoked.length,
    logoutCalls: () => logoutCalls,
    mintLogoutToken: async (claims = {}) => {
      const now = Math.floor(Date.now() / 1000);
      return sign(
        {
          iss: issuer, aud: clientId, sub: "user_e2e", iat: now, exp: now + 120, jti: crypto.randomUUID(),
          events: { "http://schemas.openid.net/event/backchannel-logout": {} },
          ...claims,
        },
        "logout+jwt",
      );
    },
    close: () => new Promise((r) => server.close(() => r())),
  };
}

/** Protected API on API_PORT: verifies at+jwt against the AS JWKS, expects `audience`. */
export async function startApi(asUrl: string, audience: string): Promise<{ url: string; close(): Promise<void> }> {
  const { createRemoteJWKSet } = await import("jose");
  const jwks = createRemoteJWKSet(new URL(`${asUrl}/jwks`));
  const server = createServer((req, res) => {
    void (async () => {
      const auth = req.headers["authorization"];
      if (typeof auth !== "string" || !auth.startsWith("Bearer ")) {
        res.writeHead(401);
        return res.end("unauthorized");
      }
      try {
        const { payload } = await jwtVerify(auth.slice(7), jwks, { issuer: asUrl, typ: "at+jwt" });
        const aud = payload.aud;
        const ok = Array.isArray(aud) ? aud.includes(audience) : aud === audience;
        if (!ok) {
          res.writeHead(401);
          return res.end("wrong audience");
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify([{ id: 1, item: "book" }, { id: 2, item: "pen" }]));
      } catch {
        res.writeHead(401);
        res.end("bad token");
      }
    })();
  });
  await new Promise<void>((r) => server.listen(API_PORT, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${API_PORT}`, close: () => new Promise((r) => server.close(() => r())) };
}
