import express from "express";
import type { SigilenServerOptions } from "@sigilen/server";
import { MemorySessionStore } from "@sigilen/server";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/express";

const env = process.env;
const apiUrl = env["SIGILEN_API_URL"];
const apiAudience = env["SIGILEN_API_AUDIENCE"];
const useStore = env["SIGILEN_SESSION_STORE"] === "memory";

const options: SigilenServerOptions = {
  issuer: env["SIGILEN_ISSUER"] ?? "",
  clientId: env["SIGILEN_CLIENT_ID"] ?? "",
  clientAuth:
    env["SIGILEN_PRIVATE_KEY"] !== undefined && env["SIGILEN_PRIVATE_KEY"] !== ""
      ? { method: "private_key_jwt", privateKey: env["SIGILEN_PRIVATE_KEY"] }
      : { method: "client_secret_basic", clientSecret: env["SIGILEN_CLIENT_SECRET"] ?? "" },
  baseUrl: env["APP_BASE_URL"] ?? "",
  ...(apiAudience !== undefined && apiAudience !== "" ? { resources: [apiAudience] } : {}),
  session: { secret: env["SIGILEN_SESSION_SECRET"] ?? "", ...(useStore ? { store: new MemorySessionStore() } : {}) },
  ...(useStore ? { routes: { backchannelLogout: "/auth/backchannel" } } : {}),
};

const app = express();
app.use(sigilen(options));

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function page(title: string, body: string): string {
  return `<!doctype html><html><head><title>${esc(title)}</title></head><body><h1>${esc(title)}</h1>${body}</body></html>`;
}

app.get("/", (req, res) => {
  const auth = getSigilen(req);
  if (auth !== null && auth.isAuthenticated) {
    const name = auth.user?.["name"] ?? auth.user?.["sub"] ?? "user";
    const email = auth.user?.["email"];
    res.send(
      page(
        "Home",
        `<p>Signed in as ${esc(name)}${typeof email === "string" ? ` (${esc(email)})` : ""}.</p>` +
          `<p><a href="/profile">Profile</a> · <a href="/orders">Orders</a></p>` +
          `<form method="post" action="/auth/logout"><button type="submit">Log out</button></form>`,
      ),
    );
    return;
  }
  res.send(page("Home", `<p><a href="/auth/login">Log in</a> · <a href="/auth/signup">Sign up</a></p>`));
});

app.get("/profile", requiresAuth(), (req, res) => {
  const auth = getSigilen(req);
  const rows = Object.entries(auth?.user ?? {})
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`)
    .join("");
  res.send(page("Profile", `<table>${rows}</table><p><a href="/">Home</a></p>`));
});

app.get("/orders", requiresAuth(), async (req, res, next) => {
  const auth = getSigilen(req);
  if (apiUrl === undefined || apiAudience === undefined) {
    res.send(page("Orders", "<p>SIGILEN_API_URL and SIGILEN_API_AUDIENCE are not configured.</p>"));
    return;
  }
  try {
    if (!auth) throw new Error("Sign in first");
    const token = await auth.getAccessToken({ resource: apiAudience });
    const target = `${apiUrl}/api/orders`;
    const apiRes = token.tokenType === "DPoP" ? await token.fetch(target) : await fetch(target, {
      headers: { authorization: `Bearer ${token.accessToken}` }, redirect: "manual", signal: AbortSignal.timeout(5000),
    });
    const text = await apiRes.text();
    res.send(page("Orders", `<p>API ${apiRes.status}:</p><pre>${esc(text)}</pre><p><a href="/">Home</a></p>`));
  } catch (e) {
    if (e instanceof Error && "code" in e && typeof (e as { code: unknown }).code === "string") {
      res.send(page("Orders", `<p>Could not call the API (${esc((e as { code: string }).code)}). Try signing in again.</p>`));
      return;
    }
    next(e);
  }
});

const port = Number(env["PORT"] ?? 3000);
app.listen(port, () => {
  console.log(`Listening on http://localhost:${port} (public base URL ${env["APP_BASE_URL"]})`);
});
