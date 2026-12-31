import assert from "node:assert/strict";
import { test } from "node:test";
import { generateKeyPair, jwtVerify, importJWK, decodeProtectedHeader } from "jose";
import { makeServer, completeLogin } from "./helpers.js";
import { BASE_URL, CLIENT_ID, ISSUER, cookieJar, FakeIssuer } from "./issuer.js";
import { accessTokenHash } from "../src/idtoken.js";
import { sha256Url } from "../src/crypto.js";

const resource = "https://api.sigilen.example";
const details = [{ type: "payment", actions: ["authorize"] }];

test("SV-20 UserInfo accepts only the current subject and projects known claims", async () => {
  const issuer = await FakeIssuer.create();
  const server = makeServer(issuer, {
    async fetch(input, init) {
      const url = new URL(String(input));
      if (url.pathname.includes(".well-known"))
        return Response.json({ ...issuer.discoveryDocument(), userinfo_endpoint: `${ISSUER}/userinfo` });
      if (url.pathname === "/userinfo") return Response.json({ sub: "subject", name: "Alex", extra: "private" });
      return issuer.fetch(input, init);
    },
  });
  const { cookies } = await completeLogin(server, issuer, { claims: { sub: "subject" } });
  const auth = await server.forRequest(new Request(BASE_URL, { headers: { cookie: cookies } }));
  const token = await auth.getAccessToken();
  assert.deepEqual(await server.grants.userInfo(token, "subject"), { sub: "subject", name: "Alex" });
  await assert.rejects(server.grants.userInfo(token, "different"));
});

for (const mode of ["query.jwt", "form_post.jwt"] as const) {
  test(`SV-18 signed request and RAR through PAR, then ${mode} callback`, async () => {
    const issuer = await FakeIssuer.create();
    const key = await generateKeyPair("ES256");
    const server = makeServer(issuer, { jar: { key: key.privateKey, kid: "client" }, responseMode: mode });
    const login = await server.login(new Request(BASE_URL), { authorizationDetails: details });
    const location = login.headers.get("location");
    assert.ok(location);
    const form = issuer.parRequests.get(new URL(location).searchParams.get("request_uri") ?? "");
    assert.ok(form);
    const { payload } = await jwtVerify(form.get("request") ?? "", key.publicKey, {
      issuer: CLIENT_ID,
      audience: ISSUER,
      typ: "oauth-authz-req+jwt",
      requiredClaims: ["exp", "jti"],
    });
    assert.deepEqual(payload.authorization_details, details);
    assert.equal(form.get("authorization_details"), JSON.stringify(details));
    assert.equal(payload.response_mode, mode);
    for (const [name, value] of Object.entries(payload)) if (typeof value === "string") form.set(name, value);
    const plain = new URL(await issuer.completeSignIn(location));
    const headers = { cookie: cookieJar(login) };
    assert.equal((await server.callback(new Request(plain, { headers }))).status, 400);
    assert.equal(issuer.count("/token"), 0);
    const signed = await issuer.signJwt(
      { ...Object.fromEntries(plain.searchParams), aud: CLIENT_ID, exp: Math.floor(Date.now() / 1000) + 60 },
      "es256",
      "oauth-authz-res+jwt",
    );
    const params = new URLSearchParams({ response: signed });
    const callback =
      mode === "query.jwt"
        ? new Request(`${plain.origin}${plain.pathname}?${params}`, { headers })
        : new Request(`${plain.origin}${plain.pathname}`, { method: "POST", headers, body: params });
    assert.equal((await server.callback(callback)).status, 302);
    assert.match(login.headers.get("set-cookie") ?? "", mode === "query.jwt" ? /SameSite=Lax/ : /SameSite=None/);
  });
}

test("SV-19 DPoP requires sender-bound tokens, retries only the nonce challenge and signs resource requests", async () => {
  const issuer = await FakeIssuer.create();
  const dpopKey = await generateKeyPair("ES256");
  let calls = 0;
  const server = makeServer(issuer, {
    resources: [resource],
    dpopKey,
    async fetch(input, init) {
      const url = String(input);
      if (url !== `${ISSUER}/token` && !url.startsWith(resource)) return issuer.fetch(input, init);
      const headers = new Headers(init?.headers);
      const proof = headers.get("dpop");
      assert.ok(proof);
      const header = decodeProtectedHeader(proof);
      assert.ok(header.jwk && !("d" in header.jwk));
      const key = await importJWK(header.jwk, "ES256");
      const { payload } = await jwtVerify(proof, key, { typ: "dpop+jwt", algorithms: ["ES256"] });
      if (url.startsWith(resource)) {
        assert.equal(payload.htu, `${resource}/orders`);
        assert.equal(payload.htm, "GET");
        assert.equal(payload.nonce, undefined);
        assert.equal(payload.ath, await sha256Url(headers.get("authorization")?.slice(5) ?? ""));
        assert.equal(init?.redirect, "manual");
        return new Response(null, { status: 204 });
      }
      if (++calls === 1) return Response.json({ error: "use_dpop_nonce" }, { status: 400, headers: { "DPoP-Nonce": "fixture" } });
      assert.equal(payload.nonce, "fixture");
      const response = await issuer.fetch(input, init);
      return Response.json({ ...(await response.json()), token_type: "DPoP" });
    },
  });
  const { cookies, callback } = await completeLogin(server, issuer);
  assert.equal(callback.status, 302);
  assert.equal(calls, 2);
  const auth = await server.forRequest(new Request(BASE_URL, { headers: { cookie: cookies } }));
  const token = await auth.getAccessToken({ resource });
  assert.equal(token.tokenType, "DPoP");
  assert.equal((await token.fetch(`${resource}/orders?limit=1`)).status, 204);
  await assert.rejects(token.fetch("https://other.example/"));
  const wrongKey = makeServer(issuer, { dpopKey: await generateKeyPair("ES256") });
  assert.equal((await wrongKey.forRequest(new Request(BASE_URL, { headers: { cookie: cookies } }))).session, null);
  assert.equal((await completeLogin(wrongKey, issuer)).callback.status, 400);
});

test("SV-19 bound refresh keeps the original proof key and handles one resource challenge", async () => {
  const issuer = await FakeIssuer.create();
  issuer.nextExpiresIn = 10;
  const dpopKey = await generateKeyPair("ES256");
  let resourceCalls = 0;
  const server = makeServer(issuer, {
    resources: [resource],
    dpopKey,
    async fetch(input, init) {
      const url = String(input);
      if (url.endsWith("/token") || url.startsWith(resource)) {
        const proof = new Headers(init?.headers).get("dpop");
        assert.ok(proof);
        const { payload } = await jwtVerify(proof, dpopKey.publicKey, { typ: "dpop+jwt" });
        if (url.startsWith(resource)) {
          if (++resourceCalls === 1)
            return new Response(null, {
              status: 401,
              headers: { "www-authenticate": 'DPoP error="use_dpop_nonce"', "dpop-nonce": "second" },
            });
          assert.equal(payload.nonce, "second");
          return new Response(null, { status: 204 });
        }
        const response = await issuer.fetch(input, init);
        return Response.json({ ...(await response.json()), token_type: "DPoP" });
      }
      return issuer.fetch(input, init);
    },
  });
  const { cookies } = await completeLogin(server, issuer);
  const auth = await server.forRequest(new Request(BASE_URL, { headers: { cookie: cookies } }));
  const grant = await auth.getAccessToken({ resource });
  assert.equal(issuer.count("/token"), 2);
  assert.equal(grant.tokenType, "DPoP");
  assert.equal((await grant.fetch(`${resource}/orders`)).status, 204);
  assert.equal(resourceCalls, 2);
});

async function grantsFixture() {
  const issuer = await FakeIssuer.create();
  const requests: URLSearchParams[] = [];
  let notification = "";
  const server = makeServer(issuer, {
    async fetch(input, init) {
      const url = new URL(String(input));
      if (url.pathname.includes(".well-known"))
        return Response.json({
          ...issuer.discoveryDocument(),
          introspection_endpoint: `${ISSUER}/introspect`,
          backchannel_authentication_endpoint: `${ISSUER}/bc-authorize`,
          device_authorization_endpoint: `${ISSUER}/device`,
        });
      if (url.pathname === "/jwks") return issuer.fetch(input, init);
      assert.equal(url.origin, ISSUER);
      assert.ok(new Headers(init?.headers).has("authorization"));
      assert.equal(init?.redirect, "manual");
      const form = new URLSearchParams(String(init?.body));
      requests.push(form);
      if (url.pathname === "/introspect") return Response.json({ active: true, scope: "read" });
      if (url.pathname === "/revoke") return new Response(null, { status: 200 });
      if (url.pathname === "/bc-authorize") {
        notification = form.get("client_notification_token") ?? "";
        return Response.json({ auth_req_id: "approval", interval: 5, expires_in: 120 });
      }
      if (url.pathname === "/device")
        return Response.json({
          device_code: "device",
          user_code: "ABCD-EFGH",
          verification_uri: `${ISSUER}/device`,
          interval: 5,
          expires_in: 120,
        });
      if (form.has("device_code")) return Response.json({ error: "slow_down" }, { status: 400 });
      return Response.json({
        access_token: "access",
        token_type: "Bearer",
        expires_in: 300,
        scope: "read",
        authorization_details: details,
        ...(form.has("auth_req_id") && {
          id_token: await issuer.signJwt({
            iss: ISSUER,
            aud: CLIENT_ID,
            sub: "test",
            iat: Math.floor(Date.now() / 1000),
            exp: Math.floor(Date.now() / 1000) + 60,
          }),
        }),
      });
    },
  });
  return {
    grants: server.grants,
    requests,
    issuer,
    notify: (body: Record<string, unknown>, token = notification) =>
      new Request(BASE_URL, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ auth_req_id: "approval", ...body }),
      }),
  };
}

test("SV-20 service grants and revocation stay outside the browser session", async () => {
  const { grants, requests } = await grantsFixture();
  const token = await grants.clientCredentials({ resource, scope: "read" });
  assert.deepEqual(token.authorizationDetails, details);
  await grants.exchange({ subjectToken: token.accessToken, resource });
  await grants.jwtBearer({ assertion: "fixture", scope: "read" });
  assert.equal((await grants.introspect(token.accessToken)).active, true);
  await grants.revoke(token.accessToken);
  assert.deepEqual(
    requests.map((form) => form.get("grant_type")),
    ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange", "urn:ietf:params:oauth:grant-type:jwt-bearer", null, null],
  );
});

test("SV-21 device and CIBA enforce pacing, single completion, RAR and ping authentication", async () => {
  const { grants, requests, notify } = await grantsFixture();
  const device = await grants.device({ scope: "read" });
  assert.equal(device.userCode, "ABCD-EFGH");
  assert.equal((await grants.poll(device)).status, "pending");
  assert.equal(requests.length, 1);
  device.nextPollAt = 0;
  assert.equal((await grants.poll(device)).status, "pending");
  assert.equal(device.interval, 10);
  const approval = await grants.ciba({ loginHint: "user", bindingMessage: "Approve", authorizationDetails: details });
  assert.equal(requests.at(-1)?.get("authorization_details"), JSON.stringify(details));
  approval.nextPollAt = 0;
  assert.equal((await grants.poll(approval)).status, "approved");
  await assert.rejects(grants.poll(approval));
  const ping = await grants.ciba({ loginHint: "user", mode: "ping" });
  await assert.rejects(grants.notify(ping, notify({}, "wrong")));
  assert.equal((await grants.notify(ping, notify({}))).status, "approved");
});

test("SV-21 CIBA push verifies request and token binding before accepting a result", async () => {
  const { grants, notify, issuer } = await grantsFixture();
  const push = await grants.ciba({ loginHint: "user", mode: "push" });
  await assert.rejects(grants.poll(push));
  const jwt = await issuer.signJwt({
    iss: ISSUER,
    aud: CLIENT_ID,
    sub: "test",
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 60,
    "urn:openid:params:jwt:claim:auth_req_id": "approval",
    at_hash: await accessTokenHash("access", "ES256"),
  });
  const body = { access_token: "access", token_type: "Bearer", expires_in: 300, id_token: jwt };
  await assert.rejects(grants.notify(push, notify({ ...body, auth_req_id: "different" })));
  assert.equal((await grants.notify(push, notify(body))).status, "approved");
  await assert.rejects(grants.notify(push, notify(body)));
});
