import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { test } from "node:test";

const entries = { ".": "createSigilenServer", "./hono": "sigilen", "./express": "sigilen" };
const npm = (...args) => execFileSync("npm", args, { encoding: "utf8" });

test("SV-01: the reproducible archive loads its public API outside the checkout", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sigilen-server-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const manifest = JSON.parse(readFileSync("package.json", "utf8"));
  const { name, version } = manifest;
  assert.equal(name, "@sigilen/server");
  assert.deepEqual(Object.keys(manifest.exports).sort(), Object.keys(entries).sort());
  assert.deepEqual(Object.keys(manifest.dependencies ?? {}), ["jose"]);
  for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
    assert.ok(!(hook in manifest.scripts), hook);
  }
  const filename = `sigilen-server-${version}.tgz`;
  const archive = join(dir, filename);
  const metadata = ["LICENSE", "README.md", "SECURITY.md"];
  const expected = ["package.json", ...metadata];
  const output = npm("run", "build", "--", "--listEmittedFiles");
  for (const [, path] of output.matchAll(/^TSFILE: (.+)$/gm)) {
    const file = relative(".", path).replaceAll("\\", "/");
    assert.match(file, /^dist\/(?:[\w-]+\/)*[\w-]+\.(?:js|d\.ts)(?:\.map)?$/);
    expected.push(file);
  }
  function pack() {
    npm("pack", "--silent", "--ignore-scripts", "--pack-destination", dir);
    return createHash("sha256").update(readFileSync(archive)).digest("hex");
  }
  const digest = pack();
  npm("run", "build");
  assert.equal(pack(), digest, "Two builds must produce identical archives");
  t.diagnostic(`${name}@${version} sha256:${digest}`);
  const files = execFileSync("tar", ["-tzf", archive], { encoding: "utf8" }).trim().split("\n");
  assert.deepEqual(files.sort(), expected.map((path) => "package/" + path).sort());
  for (const entry of Object.values(manifest.exports)) {
    for (const key of ["types", "import"]) assert.ok(files.includes(entry[key].replace("./", "package/")), entry[key]);
  }

  writeFileSync(join(dir, "package.json"), JSON.stringify({ private: true, type: "module" }));
  execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", archive], { cwd: dir });
  const installed = join(dir, "node_modules", name);
  const packed = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
  for (const field of ["name", "version", "exports", "dependencies", "peerDependencies", "peerDependenciesMeta"]) {
    assert.deepEqual(packed[field], manifest[field], field);
  }
  assert.equal(packed.license, "MIT");
  for (const file of metadata) assert.deepEqual(readFileSync(join(installed, file)), readFileSync(file));
  const readme = readFileSync(join(installed, "README.md"), "utf8");
  assert.ok(readme.includes(`https://github.com/Tanver-Hasan/sigilen-server-nodejs/releases/download/v${version}/${filename}`));
  assert.doesNotMatch(readme, /npm install (?:github:|@sigilen\/server\b)/);
  const lock = JSON.parse(readFileSync(join(dir, "package-lock.json"), "utf8"));
  assert.equal(lock.packages["node_modules/" + name].integrity, "sha512-" + createHash("sha512").update(readFileSync(archive)).digest("base64"));
  for (const [path, symbol] of Object.entries(entries)) {
    execFileSync(process.execPath, ["--input-type=module", "-e",
      `import { ${symbol} } from "${name}${path.slice(1)}"; if (typeof ${symbol} !== "function") process.exit(1);`,
    ], { cwd: dir });
  }
  if (process.env.SDK_RELEASE_DIR) copyFileSync(archive, join(process.env.SDK_RELEASE_DIR, filename));
});
