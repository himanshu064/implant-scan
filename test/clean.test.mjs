// The default run: scan -> verdict -> remove the malware code -> list the repos to stage and commit.
// Fixtures are built at run time from pieces (see helpers.mjs), so this file never contains marker text.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { tmp, write, M, pad, node, scan, SRC, gitEnv, git } from "./helpers.mjs";

const envFor = (home, extra = {}) => ({ HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is"), ...extra });

/** A git repo with clean committed files, then an infected working tree (what a poisoned pull leaves behind). */
function infectedRepo() {
  const home = tmp("clhome");
  const root = tmp("clroot");
  const app = path.join(root, "app");
  const env = gitEnv(home);
  fs.mkdirSync(app, { recursive: true });
  git(app, ["init", "-q"], env);
  write(path.join(app, "tailwind.config.js"), "module.exports = { content: [] };\n");
  write(path.join(app, "src", "orders.js"), "export const x = 1;\nexport const y = 2;\nexport const z = 3;\n");
  write(path.join(app, "package.json"), JSON.stringify({ name: "app", scripts: { dev: "next dev", build: "next build" } }, null, 2) + "\n");
  write(path.join(app, ".vscode", "tasks.json"), JSON.stringify({ version: "2.0.0", tasks: [{ label: "lint", command: "npm run lint" }] }, null, 2) + "\n");
  git(app, ["add", "-A"], env);
  git(app, ["commit", "-q", "-m", "clean"], env);
  // infection
  write(path.join(app, "tailwind.config.js"), "module.exports = { content: [] };" + pad(199) + M.bx + "\n");
  write(path.join(app, "src", "orders.js"), "export const x = 1;\nexport const y = 2;" + pad(150) + "(function(){ return 2 })();\nexport const z = 3;\n");
  write(path.join(app, "package.json"), JSON.stringify({ name: "app", scripts: { dev: "node " + "init && next dev", build: "next build" } }, null, 2) + "\n");
  write(path.join(app, "init"), M.loaderTag + pad(5) + M.campaign + "\n");
  write(path.join(app, ".vscode", "tasks.json"), JSON.stringify({ version: "2.0.0", tasks: [
    { label: "lint", command: "npm run lint" },
    { label: "eslint-check", command: "node ./public/fonts/fa-solid-400.woff2", runOptions: { runOn: "folderOpen" }, hide: true },
  ] }, null, 2) + "\n");
  write(path.join(app, "public", "fonts", "fa-solid-400.woff2"), "var a = function(){ return require('http') };\n");
  write(path.join(app, ".git", "hooks", "post-checkout"), "#!/bin/sh\n" + M.nohup + "\n", 0o755);
  // only a marker string in an ordinary script: may be a detector or notes, so it is left for the user to check
  write(path.join(app, "docs", "notes.js"), "// seen in the wild\nconst sample = '" + M.loaderTag.replace(/'/g, '"') + "';\n");
  return { home, root, app, env };
}
const read = (f) => fs.readFileSync(f, "utf8");

test("default run: verdict, malware code removed, originals kept in quarantine, repo listed to stage and commit", () => {
  const { home, root, app, env } = infectedRepo();
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home, env) });
  assert.match(r.out, /Result: LIKELY INFECTED/, r.out + r.err);
  // the malware code is gone, the user's own code is left as it was
  assert.equal(read(path.join(app, "tailwind.config.js")), "module.exports = { content: [] };\n");
  assert.equal(read(path.join(app, "src", "orders.js")), "export const x = 1;\nexport const y = 2;\nexport const z = 3;\n");
  assert.deepEqual(JSON.parse(read(path.join(app, "package.json"))).scripts, { dev: "next dev", build: "next build" });
  assert.deepEqual(JSON.parse(read(path.join(app, ".vscode", "tasks.json"))).tasks.map((t) => t.label), ["lint"]);
  for (const gone of ["init", path.join("public", "fonts", "fa-solid-400.woff2"), path.join(".git", "hooks", "post-checkout")])
    assert.ok(!fs.existsSync(path.join(app, gone)), `${gone} must be moved to quarantine`);
  assert.equal(read(path.join(app, "docs", "notes.js")).includes("seen in the wild"), true, "a MEDIUM marker-only file is not touched");
  // quarantine: every removed or edited file's original, with a manifest
  const q = path.join(home, ".is", "quarantine");
  const day = fs.readdirSync(q).find((d) => /^\d{4}-\d\d-\d\d$/.test(d));
  assert.ok(day, "dated quarantine folder");
  const man = JSON.parse(read(path.join(q, day, "manifest.json")));
  const originals = man.map((e) => path.resolve(e.original));
  for (const f of ["tailwind.config.js", path.join("src", "orders.js"), "package.json", "init", path.join(".vscode", "tasks.json"), path.join("public", "fonts", "fa-solid-400.woff2"), path.join(".git", "hooks", "post-checkout")])
    assert.ok(originals.includes(path.resolve(app, f)), `${f} in the quarantine manifest: ${JSON.stringify(man)}`);
  for (const e of man) assert.ok(e.sha256 && e.reason && e.time && e.copy && fs.existsSync(e.copy), JSON.stringify(e));
  // the repo is listed for the user to stage and commit; nothing is committed or pushed for them
  assert.match(r.out, /stage and commit/i);
  const after = r.out.split(/stage and commit/i)[1];
  assert.ok(after.includes(app), "repo path listed: " + r.out);
  assert.match(after, /tailwind\.config\.js/);
  // the fake font and `init` were never committed: once removed there is nothing for git to stage, so they are left out
  assert.doesNotMatch(after, /fa-solid-400\.woff2/);
  assert.match(after, /git -C '[^']+' add -A --/);
  assert.match(r.out, /notes\.js/, "file left for a manual check is named");
  assert.equal(git(app, ["log", "--oneline"], env).split("\n").length, 1, "no commit was made");
  // every tracked file is now byte-for-byte the clean committed version (the infection was in the working tree)
  assert.equal(git(app, ["diff", "HEAD", "--name-only"], env), "", "cleaned files equal the clean commit");
  // a rescan of the folder finds no HIGH item left
  assert.deepEqual(scan(root).inside.filter((f) => f.severity === "HIGH"), []);
  assert.doesNotMatch(r.out, /Opening (claude|codex|agy)/, "no AI agent unless asked for");
}, { timeout: 180000 });

test("infection already committed (a poisoned pull): the fix shows up as changes to commit; CRLF and JSONC are respected", () => {
  const home = tmp("clhome");
  const root = tmp("clcommitted");
  const app = path.join(root, "web");
  const env = gitEnv(home);
  fs.mkdirSync(app, { recursive: true });
  git(app, ["init", "-q"], env);
  git(app, ["config", "core.autocrlf", "false"], env);
  write(path.join(app, "next.config.js"), "module.exports = {\r\n  reactStrictMode: true," + pad(199) + M.bx + "\r\n};\r\n");
  // a tasks.json with comments cannot be rewritten safely: it must be left alone and listed
  write(path.join(app, ".vscode", "tasks.json"), '// tasks\n{ "tasks": [ { "label": "x", "command": "no' + 'de ./public/a.wo' + 'ff2", "runOptions": { "runOn": "folder' + 'Open" }, "hide": true } ] }\n');
  git(app, ["add", "-A"], env);
  git(app, ["commit", "-q", "-m", "chore: update"], env);
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home, env) });
  assert.match(r.out, /Result: LIKELY INFECTED/, r.out + r.err);
  assert.equal(read(path.join(app, "next.config.js")), "module.exports = {\r\n  reactStrictMode: true,\r\n};\r\n", "CRLF kept, only the hidden code removed");
  assert.match(git(app, ["status", "--porcelain"], env), /M next\.config\.js/);
  assert.match(read(path.join(app, ".vscode", "tasks.json")), /folderOpen/, "JSONC file not rewritten");
  assert.match(r.out, /left to check by hand[\s\S]*tasks\.json[\s\S]*remove the task/);
  assert.ok(r.out.split(/stage and commit/i)[1].includes("next.config.js"));
}, { timeout: 180000 });

test("a --dev reinstall keeps the files the user already allowed", () => {
  const home = tmp("clinst");
  const env = { HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is") };
  const mine = write(path.join(home, "mine.js"), "// mine\n");
  assert.equal(node(path.join(SRC, "install.mjs"), ["--dev", "--yes", "--no-login", "--no-path"], { env }).code, 0);
  assert.equal(node(path.join(SRC, "cli.mjs"), ["allow", mine], { env }).code, 0);
  const r = node(path.join(SRC, "install.mjs"), ["--dev", "--yes", "--no-login", "--no-path"], { env });
  assert.equal(r.code, 0, r.out + r.err);
  const list = JSON.parse(read(path.join(home, ".is", "allowlist.json"))).sha256;
  assert.ok(list.some((e) => path.resolve(e.path || "") === path.resolve(mine)), "user's entry kept: " + JSON.stringify(list));
  assert.ok(list.some((e) => /clean\.mjs$/.test(e.path || "")), "the tool's own files are allowed too");
}, { timeout: 120000 });

test("--scan-only changes nothing", () => {
  const { home, root, app, env } = infectedRepo();
  const before = read(path.join(app, "tailwind.config.js"));
  const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--yes", "--roots", root], { env: envFor(home, env) });
  assert.match(r.out, /Result: LIKELY INFECTED/, r.out + r.err);
  assert.equal(read(path.join(app, "tailwind.config.js")), before);
  assert.ok(fs.existsSync(path.join(app, "init")));
  assert.ok(!fs.existsSync(path.join(home, ".is", "quarantine")) || fs.readdirSync(path.join(home, ".is", "quarantine")).length === 0);
}, { timeout: 180000 });

test("a clean folder: CLEAN verdict, nothing to commit", () => {
  const home = tmp("clhome");
  const root = tmp("clclean");
  write(path.join(root, "app", "index.js"), "console.log(1)\n");
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home) });
  assert.match(r.out, /Result: CLEAN/, r.out + r.err);
  assert.doesNotMatch(r.out, /stage and commit/i);
}, { timeout: 180000 });
