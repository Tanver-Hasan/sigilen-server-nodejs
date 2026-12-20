import { describe, it, before, after } from "node:test";
import { spawn, type ChildProcess } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { rmSync, writeFileSync } from "node:fs";
import { startApi, startFakeAs, type FakeAs } from "./fake-as.js";
import { runFlow } from "./suite.js";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const children: ChildProcess[] = [];

let as: FakeAs;
let api: Awaited<ReturnType<typeof startApi>>;
let apiUrl = "";

async function waitForServer(url: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) throw new Error(`server at ${url} did not start`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

function spawnNode(args: string[], cwd: string, env: Record<string, string>): ChildProcess {
  const child = spawn(process.execPath, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stderr?.on("data", (d: Buffer) => {
    if (process.env["E2E_VERBOSE"] === "1") process.stderr.write(d);
  });
  children.push(child);
  return child;
}

function kill(child: ChildProcess | undefined): Promise<void> {
  return new Promise((resolve) => {
    if (child === undefined || child.exitCode !== null || child.killed) return resolve();
    if (process.platform === "win32" && child.pid !== undefined) {
      // SIGTERM only reaches the node wrapper; workerd children would survive.
      spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"]).once("exit", () => resolve());
      setTimeout(resolve, 5000).unref();
      return;
    }
    child.once("exit", () => resolve());
    child.kill();
    setTimeout(() => {
      if (child.exitCode === null) child.kill("SIGKILL");
      resolve();
    }, 5000).unref();
  });
}

function appEnv(port: number): Record<string, string> {
  return {
    SIGILEN_ISSUER: as.url,
    SIGILEN_CLIENT_ID: as.clientId,
    SIGILEN_CLIENT_SECRET: as.clientSecret,
    SIGILEN_SESSION_SECRET: "e2e-session-secret-0123456789abcdef0123456789",
    APP_BASE_URL: `http://127.0.0.1:${port}`,
    SIGILEN_API_URL: apiUrl,
    SIGILEN_API_AUDIENCE: as.audience,
    SIGILEN_SESSION_STORE: "memory",
    PORT: String(port),
  };
}

let expressBase = "";
let honoBase = "";

before(async () => {
  as = await startFakeAs();
  api = await startApi(as.url, as.audience);
  apiUrl = api.url;
  const expressPort = 31_203;
  const honoPort = 31_204;
  spawnNode(["--import", "tsx", "src/server.ts"], join(repoRoot, "examples", "express"), appEnv(expressPort));
  spawnNode(["--import", "tsx", "src/node.ts"], join(repoRoot, "examples", "hono"), appEnv(honoPort));
  expressBase = `http://127.0.0.1:${expressPort}`;
  honoBase = `http://127.0.0.1:${honoPort}`;
  await waitForServer(`${expressBase}/`);
  await waitForServer(`${honoBase}/`);
});

after(async () => {
  for (const child of children.splice(0)) await kill(child);
  await as?.close();
  await api?.close();
  rmSync(join(repoRoot, "examples", "hono", ".dev.vars"), { force: true });
});

it("express-node: full sign-in → API call → refresh → logout flow", async () => {
  await runFlow(expressBase, as, apiUrl);
});

it("hono-node: full sign-in → API call → refresh → logout flow", async () => {
  await runFlow(honoBase, as, apiUrl);
});

const SKIP_WORKERD = process.env["SIGILEN_E2E_SKIP_WORKERD"] === "1";

describe("hono-workerd", { skip: SKIP_WORKERD }, () => {
  const port = 31_205;
  const base = `http://127.0.0.1:${port}`;

  before(async () => {
    const exampleDir = join(repoRoot, "examples", "hono");
    // .dev.vars is git-ignored; the test writes it and removes it in after().
    const env = appEnv(port);
    delete env["PORT"];
    writeFileSync(
      join(exampleDir, ".dev.vars"),
      Object.entries(env)
        .map(([k, v]) => `${k}=${v}`)
        .join("\n") + "\n",
    );
    const wranglerBin = join(exampleDir, "node_modules", "wrangler", "bin", "wrangler.js");
    spawnNode([wranglerBin, "dev", "--local", "--ip", "127.0.0.1", "--port", String(port)], exampleDir, {});
    await waitForServer(`${base}/`, 60_000);
  });

  it("hono-workerd: full sign-in → API call → refresh → logout flow", async () => {
    await runFlow(base, as, apiUrl);
  });
});

