import assert from "node:assert/strict";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

const root = new URL("../docs/wiki/", import.meta.url);
const read = (name) => readFileSync(new URL(name, root), "utf8");

test("SV-19: the guide installs this release and uses the grant's transport", () => {
  const { version } = JSON.parse(readFileSync("package.json", "utf8"));
  assert.ok(read("Quickstart.md").includes(`/download/v${version}/sigilen-server-${version}.tgz`));
  assert.ok(read("Home.md").includes(`\`${version}\``));
  assert.match(read("API-reference.md"), /await grant\.fetch\(/);
  assert.doesNotMatch(read("API-reference.md"), /Bearer \$\{grant\.accessToken\}/);
});

test("every guide is reachable from the sidebar and links to existing pages", () => {
  const pages = readdirSync(root);
  assert.ok(pages.includes("Home.md"));
  const sidebar = read("_Sidebar.md");
  for (const page of pages) {
    assert.match(page, /^[A-Za-z_][A-Za-z0-9_-]*\.md$/);
    assert.ok(lstatSync(new URL(page, root)).isFile(), page);
    if (page !== "_Sidebar.md") assert.ok(sidebar.includes(`](${page})`), page);
    for (const [, link] of read(page).matchAll(/\]\(([^)]+)\)/g)) {
      if (!link.startsWith("https://")) assert.ok(pages.includes(link), `${page}: ${link}`);
    }
  }
});

test("C-60 / SV-09: examples do not log credentials or expose raw tokens in responses", () => {
  assert.ok(read("Quickstart.md").includes("```"), "Include a runnable quickstart");
  for (const page of readdirSync(root)) {
    for (const [, code] of read(page).matchAll(/```(?:tsx?|js|jsx)\n([\s\S]*?)```/g)) {
      assert.doesNotMatch(code, /console\.\w+\(|\.json\([^;]*(?:accessToken|refreshToken|idToken|clientSecret)\b/, page);
    }
  }
});
