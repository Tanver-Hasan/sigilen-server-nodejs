import { Hono } from "hono";
import { env } from "hono/adapter";
import type { Context, Env } from "hono";
import type { SigilenServerOptions } from "@sigilen/server";
import { MemorySessionStore } from "@sigilen/server";
import { sigilen, requiresAuth, getSigilen } from "@sigilen/server/hono";

export interface AppEnv {
  SIGILEN_ISSUER: string;
  SIGILEN_CLIENT_ID: string;
  SIGILEN_CLIENT_SECRET?: string;
  SIGILEN_PRIVATE_KEY?: string;
  SIGILEN_SESSION_SECRET: string;
  APP_BASE_URL: string;
  SIGILEN_API_URL?: string;
  SIGILEN_API_AUDIENCE?: string;
  /** "memory" enables a dev SessionStore and the back-channel logout route. */
  SIGILEN_SESSION_STORE?: string;
  /** Node entry only: the listen port. */
  PORT?: string;
}

// Module-level so function configs keep a stable identity for the adapter cache.
const sharedMemoryStore = new MemorySessionStore();

export function optionsFromEnv(env: AppEnv): SigilenServerOptions {
  const resources = env.SIGILEN_API_AUDIENCE !== undefined && env.SIGILEN_API_AUDIENCE !== "" ? [env.SIGILEN_API_AUDIENCE] : undefined;
  const useStore = env.SIGILEN_SESSION_STORE === "memory";
  return {
    issuer: env.SIGILEN_ISSUER,
    clientId: env.SIGILEN_CLIENT_ID,
    clientAuth:
      env.SIGILEN_PRIVATE_KEY !== undefined && env.SIGILEN_PRIVATE_KEY !== ""
        ? { method: "private_key_jwt", privateKey: env.SIGILEN_PRIVATE_KEY }
        : { method: "client_secret_basic", clientSecret: env.SIGILEN_CLIENT_SECRET ?? "" },
    baseUrl: env.APP_BASE_URL,
    ...(resources !== undefined ? { resources } : {}),
    session: { secret: env.SIGILEN_SESSION_SECRET, ...(useStore ? { store: sharedMemoryStore } : {}) },
    ...(useStore ? { routes: { backchannelLogout: "/auth/backchannel" } } : {}),
  };
}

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

async function orders(c: Context): Promise<Response> {
  const auth = getSigilen(c);
  const apiUrl = env(c).SIGILEN_API_URL;
  const apiAudience = env(c).SIGILEN_API_AUDIENCE;
  if (apiUrl === undefined || apiAudience === undefined) {
    return c.html(page("Orders", "<p>SIGILEN_API_URL and SIGILEN_API_AUDIENCE are not configured.</p>"));
  }
  try {
    if (!auth) throw new Error("Sign in first");
    const token = await auth.getAccessToken({ resource: apiAudience });
    const target = `${apiUrl}/api/orders`;
    const res = token.tokenType === "DPoP" ? await token.fetch(target) : await fetch(target, {
      headers: { authorization: `Bearer ${token.accessToken}` }, redirect: "manual", signal: AbortSignal.timeout(5000),
    });
    const text = await res.text();
    return c.html(page("Orders", `<p>API ${res.status}:</p><pre>${esc(text)}</pre><p><a href="/">Home</a></p>`));
  } catch (e) {
    const code = e instanceof Error && "code" in e ? String((e as { code: unknown }).code) : "error";
    return c.html(page("Orders", `<p>Could not call the API (${esc(code)}). Try signing in again.</p><p><a href="/">Home</a></p>`));
  }
}

/** Shared app factory: pass options directly (Node) or a function of the Worker env. */
export function createApp(config: SigilenServerOptions | ((c: Context<Env>) => SigilenServerOptions)): Hono<{ Bindings: AppEnv }> {
  const app = new Hono<{ Bindings: AppEnv }>();
  app.use(sigilen(config));

  app.get("/", (c) => {
    const auth = getSigilen(c);
    if (auth !== null && auth.isAuthenticated) {
      const name = auth.user?.["name"] ?? auth.user?.["sub"] ?? "user";
      const email = auth.user?.["email"];
      return c.html(
        page(
          "Home",
          `<p>Signed in as ${esc(name)}${typeof email === "string" ? ` (${esc(email)})` : ""}.</p>` +
            `<p><a href="/profile">Profile</a> · <a href="/orders">Orders</a></p>` +
            `<form method="post" action="/auth/logout"><button type="submit">Log out</button></form>`,
        ),
      );
    }
    return c.html(page("Home", `<p><a href="/auth/login">Log in</a> · <a href="/auth/signup">Sign up</a></p>`));
  });

  app.get("/profile", requiresAuth(), (c) => {
    const auth = getSigilen(c);
    const rows = Object.entries(auth?.user ?? {})
      .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`)
      .join("");
    return c.html(page("Profile", `<table>${rows}</table><p><a href="/">Home</a></p>`));
  });

  app.get("/orders", requiresAuth(), orders);

  return app;
}
