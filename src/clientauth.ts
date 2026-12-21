import { SignJWT, importJWK, importPKCS8, type JWK } from "jose";
import { isRecord, randomUrlSafe } from "./crypto.js";

export type ClientAuth =
  | {
      readonly method: "private_key_jwt";
      readonly privateKey: JWK | CryptoKey | string; // JWK, CryptoKey or PKCS#8 PEM
      readonly kid?: string;
      readonly alg?: "ES256" | "RS256" | "PS256";
    }
  | { readonly method: "client_secret_basic"; readonly clientSecret: string };

export type NormalizedClientAuth = ClientAuth;

export function normalizeClientAuth(auth: ClientAuth): NormalizedClientAuth {
  if (!isRecord(auth) || typeof auth["method"] !== "string") throw new TypeError("clientAuth is required");
  if (auth.method === "client_secret_basic") {
    if (typeof auth.clientSecret !== "string" || auth.clientSecret === "") {
      throw new TypeError("clientAuth.clientSecret is required");
    }
    return auth;
  }
  if (auth.method === "private_key_jwt") {
    const key = auth.privateKey;
    if (typeof key !== "string" && !isRecord(key) && !(key instanceof CryptoKey)) {
      throw new TypeError("clientAuth.privateKey is required");
    }
    if (auth.alg !== undefined && !["ES256", "RS256", "PS256"].includes(auth.alg)) {
      throw new TypeError('clientAuth.alg must be "ES256", "RS256" or "PS256"');
    }
    if (isRecord(key)) {
      const jwk = key as JWK;
      if (jwk.kty === "oct") throw new TypeError("clientAuth.privateKey must not be a symmetric key");
      if (typeof jwk.d !== "string") throw new TypeError("clientAuth.privateKey must be a private key");
    }
    if (key instanceof CryptoKey && key.type !== "private") {
      throw new TypeError("clientAuth.privateKey must be a private key");
    }
    return auth;
  }
  throw new TypeError('clientAuth.method must be "private_key_jwt" or "client_secret_basic"');
}

function algForKey(alg: unknown, key: CryptoKey | JWK, explicit: string | undefined): string {
  if (explicit !== undefined) return explicit;
  if (key instanceof CryptoKey) {
    const name = (key.algorithm as { name?: string }).name;
    const namedCurve = (key.algorithm as { namedCurve?: string }).namedCurve;
    if (name === "ECDSA" && namedCurve === "P-256") return "ES256";
    if (name === "RSASSA-PKCS1-v1_5") return "RS256";
    if (name === "RSA-PSS") return "PS256";
    throw new TypeError(`clientAuth.alg is required for key algorithm ${String(name)}`);
  }
  if (key.kty === "EC" && key.crv === "P-256") return "ES256";
  if (key.kty === "RSA") return "RS256";
  throw new TypeError(`clientAuth.alg is required for key type ${String(key.kty)}`);
}

/** Builds private_key_jwt assertions (RFC 7523) and client_secret_basic headers. Resolves keys lazily, once. */
export class ClientAuthenticator {
  private resolved: Promise<{ key: CryptoKey; alg: string }> | null = null;

  constructor(
    private readonly auth: NormalizedClientAuth,
    private readonly clientId: string,
    private readonly issuer: string,
  ) {}

  private resolveKey(): Promise<{ key: CryptoKey; alg: string }> {
    this.resolved ??= (async () => {
      if (this.auth.method !== "private_key_jwt") throw new TypeError("not private_key_jwt");
      const raw = this.auth.privateKey;
      const explicit = this.auth.alg;
      if (typeof raw === "string") {
        // PKCS#8 PEM: alg cannot be sniffed — try the configured alg, else ES256 then RS256.
        const candidates = explicit !== undefined ? [explicit] : ["ES256", "RS256"];
        let lastError: unknown;
        for (const alg of candidates) {
          try {
            const key = await importPKCS8(raw, alg);
            return { key, alg };
          } catch (e) {
            lastError = e;
          }
        }
        throw new TypeError("clientAuth.privateKey could not be imported", { cause: lastError });
      }
      if (raw instanceof CryptoKey) {
        const alg = algForKey(undefined, raw, explicit);
        return { key: raw, alg };
      }
      const jwk = raw as JWK;
      const alg = algForKey(undefined, jwk, explicit);
      const key = await importJWK(jwk, alg);
      if (!(key instanceof CryptoKey)) throw new TypeError("clientAuth.privateKey must be asymmetric");
      return { key, alg };
    })();
    return this.resolved;
  }

  /** iss = sub = clientId, aud = issuer, fresh jti, exp = now + 60. A fresh assertion per call. */
  private async assertion(): Promise<string> {
    if (this.auth.method !== "private_key_jwt") throw new TypeError("not private_key_jwt");
    const { key, alg } = await this.resolveKey();
    const header: { alg: string; typ: string; kid?: string } = { alg, typ: "JWT" };
    if (this.auth.kid !== undefined) header.kid = this.auth.kid;
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({})
      .setProtectedHeader(header)
      .setIssuer(this.clientId)
      .setSubject(this.clientId)
      .setAudience(this.issuer)
      .setJti(randomUrlSafe(24))
      .setIssuedAt(now)
      .setExpirationTime(now + 60)
      .sign(key);
  }

  /** Adds client authentication to a token/PAR/revocation request. */
  async apply(form: URLSearchParams, headers: Headers): Promise<void> {
    if (this.auth.method === "client_secret_basic") {
      // RFC 6749 §2.3.1: each value is form-encoded before joining.
      const encoded = `${encodeURIComponent(this.clientId)}:${encodeURIComponent(this.auth.clientSecret)}`;
      headers.set("authorization", `Basic ${btoa(encoded)}`);
      return;
    }
    form.set("client_id", this.clientId);
    form.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
    form.set("client_assertion", await this.assertion());
  }
}
