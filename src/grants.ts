import type { JWTVerifyGetKey } from "jose";
import { details, invalid, type AuthorizationDetail, type Sender } from "./authorization.js";
import type { NormalizedOptions } from "./config.js";
import { isRecord, randomUrlSafe, timingSafeEqualString } from "./crypto.js";
import type { Discovery } from "./discovery.js";
import { serverErrorCode, SigilenServerError } from "./errors.js";
import { accessTokenHash, algorithmsFor, verifyIdToken } from "./idtoken.js";
import type { AccessTokenResult } from "./server.js";

const CIBA = "urn:openid:params:grant-type:ciba";
const DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";

export interface GrantOptions {
  scope?: string;
  resource?: string;
}

export interface CibaOptions extends GrantOptions {
  loginHint: string;
  mode?: "poll" | "ping" | "push";
  requestedExpiry?: number;
  bindingMessage?: string;
  authorizationDetails?: readonly AuthorizationDetail[];
}

/** Secret server state. Persist under an opaque application id, locked across poll and notification handling. */
export interface PendingGrant {
  issuer: string;
  clientId: string;
  mode: "device" | "poll" | "ping" | "push";
  id: string;
  notification?: string;
  expiresAt: number;
  interval: number;
  nextPollAt: number;
  complete: boolean;
  scope: string;
  resource: string;
  userCode?: string;
  verificationUri?: string;
}

export type ApprovalResult =
  | { status: "pending" | "denied" | "expired" }
  | { status: "approved"; token: AccessTokenResult; subject?: string };

type Reply = { status: number; body: Record<string, unknown> };
type Post = (url: string, form: URLSearchParams, empty?: boolean) => Promise<Reply>;

function required(value: unknown) {
  if (typeof value !== "string" || !value.trim()) invalid();
  return value;
}

function seconds(value: unknown) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0 || value > 2147483647) invalid();
  return value;
}

function checked({ status, body }: Reply) {
  if (status !== 200 || body.error !== undefined) {
    throw new SigilenServerError(serverErrorCode(body.error, "invalid_request"), status >= 500 ? 503 : 400, "Grant request refused.");
  }
  return body;
}

function parameters(input: GrantOptions) {
  const form = new URLSearchParams();
  if (input.scope !== undefined) form.set("scope", required(input.scope));
  if (input.resource !== undefined) form.set("resource", required(input.resource));
  return form;
}

export class ServerGrants {
  constructor(
    private readonly options: NormalizedOptions,
    private readonly discovery: Discovery,
    private readonly sender: Sender,
    private readonly keys: () => Promise<JWTVerifyGetKey>,
    private readonly post: Post,
  ) {}

  private token(body: Record<string, unknown>, input: GrantOptions) {
    if (required(body.token_type).toLowerCase() !== this.sender.type.toLowerCase()) invalid();
    return this.sender.bind(
      input.resource ?? this.options.issuer,
      required(body.access_token),
      Math.floor(Date.now() / 1000) + seconds(body.expires_in),
      body.scope === undefined ? (input.scope ?? "") : required(body.scope),
      body.authorization_details === undefined ? undefined : details(body.authorization_details),
    );
  }

  private async grant(input: GrantOptions, fields: Record<string, string>) {
    const form = parameters(input);
    for (const [name, value] of Object.entries(fields)) form.set(name, required(value));
    const body = checked(await this.post((await this.discovery.metadata()).tokenEndpoint, form));
    if (body.issued_token_type !== undefined && body.issued_token_type !== ACCESS) invalid();
    return this.token(body, input);
  }

  clientCredentials(input: GrantOptions = {}) {
    return this.grant(input, { grant_type: "client_credentials" });
  }

  jwtBearer(input: GrantOptions & { assertion: string }) {
    return this.grant(input, { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: input.assertion });
  }

  exchange(input: GrantOptions & { subjectToken: string; subjectTokenType?: string; actorToken?: string }) {
    return this.grant(input, {
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      subject_token: input.subjectToken,
      subject_token_type: input.subjectTokenType ?? ACCESS,
      requested_token_type: ACCESS,
      ...(input.actorToken !== undefined && { actor_token: input.actorToken, actor_token_type: ACCESS }),
    });
  }

  async userInfo(grant: AccessTokenResult, expectedSubject: string) {
    if (!grant.scope.split(/\s+/).includes("openid")) invalid();
    const url = required((await this.discovery.metadata()).userInfoEndpoint);
    const response = await grant.fetch(url, { headers: { accept: "application/json" } });
    if (response.status !== 200) invalid();
    const body: unknown = await response.json().catch(() => null);
    if (!isRecord(body) || body.sub !== required(expectedSubject)) invalid();
    return {
      sub: expectedSubject,
      ...(typeof body.name === "string" && { name: body.name }),
      ...(typeof body.email === "string" && { email: body.email }),
      ...(typeof body.email_verified === "boolean" && { emailVerified: body.email_verified }),
    };
  }

  async introspect(token: string) {
    const url = required((await this.discovery.metadata()).introspectionEndpoint);
    const body = checked(await this.post(url, new URLSearchParams({ token: required(token) })));
    if (typeof body.active !== "boolean") invalid();
    return body.active ? { ...body, active: true } : { active: false };
  }

  async revoke(token: string, hint: "access_token" | "refresh_token" = "access_token") {
    const url = required((await this.discovery.metadata()).revocationEndpoint);
    checked(await this.post(url, new URLSearchParams({ token: required(token), token_type_hint: hint }), true));
  }

  private pending(mode: PendingGrant["mode"], input: GrantOptions, data: Record<string, unknown>): PendingGrant {
    const interval = data.interval === undefined ? 5 : seconds(data.interval);
    const now = Date.now();
    return {
      mode,
      issuer: this.options.issuer,
      clientId: this.options.clientId,
      id: required(mode === "device" ? data.device_code : data.auth_req_id),
      scope: input.scope ?? "",
      resource: input.resource ?? this.options.issuer,
      complete: false,
      interval,
      expiresAt: now + 1000 * seconds(data.expires_in),
      nextPollAt: now + 1000 * interval,
    };
  }

  async device(input: GrantOptions = {}) {
    const form = parameters(input);
    form.set("client_id", this.options.clientId);
    const data = checked(await this.post(required((await this.discovery.metadata()).deviceEndpoint), form));
    const uri = new URL(required(data.verification_uri));
    if (uri.origin !== this.options.issuerUrl.origin || uri.username || uri.password) invalid();
    return { ...this.pending("device", input, data), userCode: required(data.user_code), verificationUri: uri.href };
  }

  async ciba(input: CibaOptions) {
    const mode = input.mode ?? "poll";
    if (!["poll", "ping", "push"].includes(mode) || (mode === "push" && this.options.dpopKey)) invalid();
    const scope = input.scope ?? "openid";
    if (!scope.split(/\s+/).includes("openid") || required(input.loginHint).length > 256) invalid();
    const form = parameters({ ...input, scope });
    form.set("login_hint", input.loginHint);
    if (input.bindingMessage !== undefined) {
      if (input.bindingMessage.length > 150) invalid();
      form.set("binding_message", required(input.bindingMessage));
    }
    if (input.requestedExpiry !== undefined) {
      if (seconds(input.requestedExpiry) < 60 || input.requestedExpiry > 600) invalid();
      form.set("requested_expiry", String(input.requestedExpiry));
    }
    if (input.authorizationDetails !== undefined) form.set("authorization_details", JSON.stringify(details(input.authorizationDetails)));
    const notification = mode === "poll" ? undefined : randomUrlSafe();
    if (notification) form.set("client_notification_token", notification);
    const data = checked(await this.post(required((await this.discovery.metadata()).backchannelEndpoint), form));
    return { ...this.pending(mode, { ...input, scope }, data), notification };
  }

  private check(state: PendingGrant) {
    if (
      state.complete !== false ||
      state.issuer !== this.options.issuer ||
      state.clientId !== this.options.clientId ||
      !Number.isSafeInteger(state.expiresAt) ||
      !Number.isSafeInteger(state.nextPollAt) ||
      !required(state.id)
    )
      invalid();
    seconds(state.interval);
  }

  async poll(state: PendingGrant): Promise<ApprovalResult> {
    this.check(state);
    if (state.mode !== "device" && state.mode !== "poll") invalid();
    return this.redeem(state, false);
  }

  async notify(state: PendingGrant, request: Request): Promise<ApprovalResult> {
    this.check(state);
    if (
      (state.mode !== "ping" && state.mode !== "push") ||
      request.method !== "POST" ||
      request.headers.get("content-type")?.split(";")[0] !== "application/json" ||
      !state.notification ||
      !timingSafeEqualString(request.headers.get("authorization") ?? "", `Bearer ${state.notification}`)
    )
      invalid();
    const body: unknown = await request.json().catch(() => null);
    if (!isRecord(body) || body.auth_req_id !== state.id) invalid();
    this.check(state);
    if (state.mode === "ping") return this.redeem(state, true);
    state.complete = true;
    if (Date.now() >= state.expiresAt) return { status: "expired" };
    if (body.error === "access_denied") return { status: "denied" };
    return this.finish(state, checked({ status: 200, body }));
  }

  private async redeem(state: PendingGrant, notified: boolean): Promise<ApprovalResult> {
    if (Date.now() >= state.expiresAt) {
      state.complete = true;
      return { status: "expired" };
    }
    if (!notified && Date.now() < state.nextPollAt) return { status: "pending" };
    // A lost reply can mean the issuer consumed the grant. Only an explicit pending response reopens it.
    state.complete = true;
    const form = new URLSearchParams(
      state.mode === "device" ? { grant_type: DEVICE, device_code: state.id } : { grant_type: CIBA, auth_req_id: state.id },
    );
    const result = await this.post((await this.discovery.metadata()).tokenEndpoint, form);
    if (result.status === 400) {
      const error = result.body.error;
      if (error === "expired_token") return { status: "expired" };
      if (error === "access_denied") return { status: "denied" };
      if (error === "slow_down" || error === "authorization_pending") {
        if (error === "slow_down") state.interval += 5;
        state.nextPollAt = Date.now() + state.interval * 1000;
        state.complete = false;
        return { status: "pending" };
      }
    }
    return this.finish(state, checked(result));
  }

  private async finish(state: PendingGrant, body: Record<string, unknown>): Promise<ApprovalResult> {
    const token = this.token(body, state);
    if (state.mode === "device" && !state.scope.split(/\s+/).includes("openid") && body.id_token === undefined) {
      return { status: "approved", token };
    }
    const meta = await this.discovery.metadata();
    const verified = await verifyIdToken(required(body.id_token), await this.keys(), {
      issuer: this.options.issuer,
      clientId: this.options.clientId,
      now: new Date(),
      accessToken: token.accessToken,
      algorithms: algorithmsFor(meta.idTokenSigningAlgValues),
      clockToleranceSeconds: this.options.clockToleranceSeconds,
    });
    if (state.mode === "push") {
      const claims = verified.payload;
      if (
        verified.algorithm === "ML-DSA-65" ||
        claims["urn:openid:params:jwt:claim:auth_req_id"] !== state.id ||
        typeof claims.at_hash !== "string"
      )
        invalid();
      if (
        body.refresh_token !== undefined &&
        claims["urn:openid:params:jwt:claim:rt_hash"] !== (await accessTokenHash(required(body.refresh_token), verified.algorithm))
      )
        invalid();
    }
    return { status: "approved", token, subject: verified.subject };
  }
}
