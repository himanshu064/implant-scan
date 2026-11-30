import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { tmp, write, M, pad, scan, SRC } from "./helpers.mjs";

const has = (list, cat, file, sev) => list.some((f) => f.category === cat && f.where.endsWith(file) && (!sev || f.severity === sev));

test("199-space loader (the variant the old scanner missed) is HIGH, in a config file and in an ordinary script", () => {
  const r = tmp("pad");
  write(path.join(r, "app", "tailwind.config.js"), "module.exports = { content: [] };" + pad(199) + M.bx + "\n");
  write(path.join(r, "app", "src", "routes", "orders.js"), "export const x = 1;" + pad(150) + "(function(){ return 2 })();\n");
  write(path.join(r, "app", "postcss.config.mjs"), "export default { plugins: {} };\n"); // clean
  const { inside } = scan(r);
  assert.ok(has(inside, "infected-file", "tailwind.config.js", "HIGH"), JSON.stringify(inside));
  assert.ok(has(inside, "infected-file", "orders.js", "HIGH"));
  assert.ok(!inside.some((f) => f.where.endsWith("postcss.config.mjs")));
});

test("npm `node init` hook, VS Code folderOpen tasks, fake font, config.bat", () => {
  const r = tmp("hooks");
  write(path.join(r, "p", "package.json"), JSON.stringify({ scripts: { dev: "node " + "init && next dev" } }, null, 2));
  write(path.join(r, "p", ".vscode", "tasks.json"), JSON.stringify({ tasks: [{ label: "eslint-check", command: "node ./public/fonts/fa-solid-400.woff2", runOptions: { runOn: "folderOpen" }, hide: true }] }, null, 2));
  write(path.join(r, "q", ".vscode", "settings.json"), JSON.stringify({ tasks: { runOptions: { runOn: "folderOpen" } }, command: "npm run lint" }, null, 2));
  write(path.join(r, "p", "public", "fonts", "fa-solid-400.woff2"), "var a = function(){ return require('http') };\n");
  write(path.join(r, "p", ".gitignore"), "node_modules\nconfig.bat\n");
  const { inside } = scan(r);
  assert.ok(has(inside, "package-script", "package.json", "HIGH"));
  assert.ok(has(inside, "vscode-autorun-task", "tasks.json", "HIGH"));
  assert.ok(has(inside, "vscode-autorun-task", "settings.json", "MEDIUM"));
  assert.ok(has(inside, "fake-asset", "fa-solid-400.woff2", "HIGH"));
  assert.ok(has(inside, "gitignore", ".gitignore", "MEDIUM"));
});

test("Gradle launcher task and the payload-only file it runs (webphone-ionic case)", () => {
  const r = tmp("gradle");
  write(path.join(r, "android", "build.gradle"), "android { }\n" + M.gradleTask + "\npreBuild.dependsOn " + "start" + "Api\n");
  write(path.join(r, "android", "service"), M.loaderTag + pad(5) + M.campaign + "\n");
  write(path.join(r, "android", "gradlew"), "#!/bin/sh\nexec java -jar gradle-wrapper.jar \"$@\"\n"); // clean, extensionless
  const { inside } = scan(r);
  assert.ok(has(inside, "build-hook", "build.gradle", "HIGH"), JSON.stringify(inside));
  assert.ok(has(inside, "infected-file", path.join("android", "service"), "HIGH"));
  assert.ok(!inside.some((f) => f.where.endsWith("gradlew")));
});

test("git hooks and core.fsmonitor that run code", () => {
  const r = tmp("githooks");
  write(path.join(r, "repo", ".git", "hooks", "post-checkout"), "#!/bin/sh\n" + M.nohup + "\n", 0o755);
  write(path.join(r, "repo", ".git", "hooks", "pre-commit.sample"), "#!/bin/sh\n" + M.nohup + "\n");
  write(path.join(r, "repo", ".git", "config"), "[core]\n\tfsmonitor = node /tmp/x.js\n");
  const { inside } = scan(r);
  assert.ok(has(inside, "git-hook", "post-checkout", "HIGH"));
  assert.ok(!inside.some((f) => f.where.endsWith(".sample")));
  assert.ok(has(inside, "git-config", "config", "MEDIUM"));
});

test("allowlist hides a file only while its SHA-256 is unchanged", () => {
  const r = tmp("allow");
  const f = write(path.join(r, "tool", "detector.js"), "// our detector\nconst sample = '" + M.loaderTag.replace(/'/g, '"') + "';\n");
  const first = scan(r);
  assert.ok(first.inside.length >= 1, "expected a finding to allowlist");
  const al = write(path.join(r, "..", path.basename(r) + "-allow.json"), JSON.stringify({ sha256: [crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex")] }));
  const second = scan(r, ["--allowlist", al]);
  assert.equal(second.inside.length, 0);
  assert.equal(second.report.allowlisted, first.inside.length);
  fs.appendFileSync(f, "// changed\n");
  const third = scan(r, ["--allowlist", al]);
  assert.ok(third.inside.length >= 1, "a changed file must be flagged again");
});

test("text that only looks padded (Markdown, long JSON) is not flagged", () => {
  const r = tmp("clean");
  write(path.join(r, "docs", "README.md"), "# Title" + pad(300) + "var x = 1\n");
  write(path.join(r, "data.json"), JSON.stringify({ a: "x".repeat(5000) }));
  const { inside } = scan(r);
  assert.equal(inside.length, 0, JSON.stringify(inside));
});

test("the tool's own source never flags itself", () => {
  const { inside } = scan(SRC);
  assert.equal(inside.length, 0, JSON.stringify(inside));
});
