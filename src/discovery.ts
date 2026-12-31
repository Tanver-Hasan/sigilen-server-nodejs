import { SigilenServerError, networkError } from "./errors.js";
import type { NormalizedOptions } from "./config.js";
import { checkEndpointUrl } from "./config.js";
import { isRecord } from "./crypto.js";

export interface IssuerMetadata {
  readonly introspectionEndpoint: string | null;
  readonly userInfoEndpoint: string | null;
  readonly deviceEndpoint: string | null;
  readonly backchannelEndpoint: string | null;
  readonly authorizationEndpoint: string;
  readonly tokenEndpoint: string;
  readonly jwksUri: string;
  readonly parEndpoint: string | null;
  readonly endSessionEndpoint: string | null;
  readonly revocationEndpoint: string | null;
  readonly idTokenSigningAlgValues: readonly string[];
  readonly backchannelLogoutSupported: boolean;
  readonly authorizationResponseIssParameterSupported: boolean;
  readonly requirePushedAuthorizationRequests: boolean;
}

function requiredEndpoint(doc: Record<string, unknown>, name: string): string {
  const value = doc[name];
  if (typeof value !== "string" || value === "") {
    throw new SigilenServerError("discovery_failed", 503, "The issuer metadata is incomplete.");
  }
  return value;
}

function optionalEndpoint(doc: Record<string, unknown>, name: string): string | null {
  const value = doc[name];
  return typeof value === "string" && value !== "" ? value : null;
}

/**
 * Loads `{issuer}/.well-known/openid-configuration`. The document's `issuer`
 * must equal the configured issuer exactly; every endpoint except `jwks_uri`
 * must be on the issuer origin; `jwks_uri` must be https (loopback http ok).
 * Successful results cache per instance; failures are not; concurrent
 * callers share one in-flight fetch.
 */
export class Discovery {
  private cached: IssuerMetadata | null = null;
  private pending: Promise<IssuerMetadata> | null = null;

  constructor(private readonly options: NormalizedOptions) {}

  metadata(): Promise<IssuerMetadata> {
    if (this.cached !== null) return Promise.resolve(this.cached);
    this.pending ??= this.fetchMetadata()
      .then((meta) => {
        this.cached = meta;
        return meta;
      })
      .finally(() => {
        this.pending = null;
      });
    return this.pending;
  }

  private async fetchMetadata(): Promise<IssuerMetadata> {
    const url = `${this.options.issuer}/.well-known/openid-configuration`;
    let res: Response;
    try {
      res = await this.options.fetch(url, {
        redirect: "manual",
        signal: AbortSignal.timeout(this.options.timeoutMs),
        headers: { accept: "application/json" },
      });
    } catch (e) {
      throw networkError(e);
    }
    if (res.status !== 200) {
      throw new SigilenServerError("discovery_failed", 503, "Issuer discovery failed.");
    }
    let doc: unknown;
    try {
      doc = await res.json();
    } catch {
      throw new SigilenServerError("discovery_failed", 503, "Issuer discovery returned invalid JSON.");
    }
    if (!isRecord(doc)) throw new SigilenServerError("discovery_failed", 503, "Issuer discovery returned invalid JSON.");
    if (doc["issuer"] !== this.options.issuer) {
      throw new SigilenServerError("discovery_failed", 503, "Issuer discovery returned a different issuer.");
    }

    const issuerOrigin = this.options.issuerUrl.origin;
    const onOrigin = (endpoint: string, name: string): string => {
      const parsed = checkEndpointUrl(endpoint, name);
      if (parsed.origin !== issuerOrigin) {
        throw new SigilenServerError("discovery_failed", 503, `Issuer metadata endpoint ${name} is off the issuer origin.`);
      }
      return parsed.toString().replace(/\/+$/, "");
    };

    const jwksUri = checkEndpointUrl(requiredEndpoint(doc, "jwks_uri"), "jwks_uri").toString().replace(/\/+$/, "");

    const algs = doc["id_token_signing_alg_values_supported"];
    const idTokenSigningAlgValues =
      Array.isArray(algs) ? algs.filter((a): a is string => typeof a === "string") : [];

    const optional = (name: string) => {
      const value = optionalEndpoint(doc, name);
      return value === null ? null : onOrigin(value, name);
    };
    return {
      introspectionEndpoint: optional("introspection_endpoint"),
      userInfoEndpoint: optional("userinfo_endpoint"),
      deviceEndpoint: optional("device_authorization_endpoint"),
      backchannelEndpoint: optional("backchannel_authentication_endpoint"),
      authorizationEndpoint: onOrigin(requiredEndpoint(doc, "authorization_endpoint"), "authorization_endpoint"),
      tokenEndpoint: onOrigin(requiredEndpoint(doc, "token_endpoint"), "token_endpoint"),
      jwksUri,
      parEndpoint: optionalEndpoint(doc, "pushed_authorization_request_endpoint") !== null
        ? onOrigin(optionalEndpoint(doc, "pushed_authorization_request_endpoint") ?? "", "pushed_authorization_request_endpoint")
        : null,
      endSessionEndpoint:
        optionalEndpoint(doc, "end_session_endpoint") !== null
          ? onOrigin(optionalEndpoint(doc, "end_session_endpoint") ?? "", "end_session_endpoint")
          : null,
      revocationEndpoint:
        optionalEndpoint(doc, "revocation_endpoint") !== null
          ? onOrigin(optionalEndpoint(doc, "revocation_endpoint") ?? "", "revocation_endpoint")
          : null,
      idTokenSigningAlgValues,
      backchannelLogoutSupported: doc["backchannel_logout_supported"] === true,
      authorizationResponseIssParameterSupported: doc["authorization_response_iss_parameter_supported"] === true,
      requirePushedAuthorizationRequests: doc["require_pushed_authorization_requests"] === true,
    };
  }
}
