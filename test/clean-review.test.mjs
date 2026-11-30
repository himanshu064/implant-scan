// Regression tests for the line-by-line review of the clean-up (27 Nov 2026). Each test reproduces one problem.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { tmp, write, M, pad, node, SRC, gitEnv, git, IS_WIN } from "./helpers.mjs";
import { cleanFindings } from "../src/clean.mjs";

const envFor = (home, extra = {}) => ({ HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is"), ...extra });
const read = (f) => fs.readFileSync(f, "utf8");
const addLines = (out) => out.split("\n").filter((l) => /git -C .+ add -A --/.test(l)).map((l) => l.trim());

test("R1: the printed git command quotes attacker-chosen names so pasting it cannot run code", () => {
  const home = tmp("rvhome");
  const root = tmp("rvroot");
  const app = path.join(root, "app");
  const env = gitEnv(home);
  fs.mkdirSync(app, { recursive: true });
  git(app, ["init", "-q"], env);
  const name = IS_WIN ? "x$(whoami).woff2" : "x$(id)`id`.woff2";
  write(path.join(app, "public", name), "var a = function(){ return require('http') };\n");
  git(app, ["add", "-A"], env); git(app, ["commit", "-q", "-m", "poison"], env);
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home, env) });
  const lines = addLines(r.out);
  assert.equal(lines.length, 1, r.out + r.err);
  assert.ok(!lines[0].includes(`"public/${name}"`), "no double quotes around a name with $(...): " + lines[0]);
  assert.ok(lines[0].includes(`'public/${name}'`), "single-quoted (literal in PowerShell and sh): " + lines[0]);
  // and the command really stages the removal when run by a shell
  const shell = IS_WIN ? ["powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", lines[0]]] : ["/bin/sh", ["-c", lines[0]]];
  const run = spawnSync(shell[0], shell[1], { env: { ...process.env, ...env }, encoding: "utf8" });
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.match(git(app, ["status", "--porcelain"], env), new RegExp(`^D  public/`, "m"));
}, { timeout: 180000 });

test("R2: a removed file that git never tracked is not put in the git add command (it would fail)", () => {
  const home = tmp("rvhome");
  const root = tmp("rvroot");
  const app = path.join(root, "app");
  const env = gitEnv(home);
  fs.mkdirSync(app, { recursive: true });
  git(app, ["init", "-q"], env);
  write(path.join(app, "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  git(app, ["add", "-A"], env); git(app, ["commit", "-q", "-m", "poison"], env);
  write(path.join(app, "public", "fa-solid-400.woff2"), "var a = function(){ return require('http') };\n"); // untracked
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home, env) });
  const lines = addLines(r.out);
  assert.equal(lines.length, 1, r.out + r.err);
  assert.ok(lines[0].includes("tailwind.config.js"));
  assert.ok(!lines[0].includes("fa-solid-400.woff2"), "untracked removed file left out: " + lines[0]);
  const shell = IS_WIN ? ["powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", lines[0]]] : ["/bin/sh", ["-c", lines[0]]];
  const run = spawnSync(shell[0], shell[1], { env: { ...process.env, ...env }, encoding: "utf8" });
  assert.equal(run.status, 0, "the printed command works: " + run.stdout + run.stderr);
}, { timeout: 180000 });

test("R4/R5/R8: non-file findings get their own hint; files inside a moved folder count as fixed; quarantine is never touched", () => {
  const base = tmp("rvq");
  const q = path.join(base, "quarantine");
  const hidden = path.join(base, "home", ".node_modules");
  write(path.join(hidden, "package.json"), '{"dependencies":{"socket.io-client":"4"}}');
  const runner = write(path.join(hidden, M.runnerName), "x\n");
  const inQ = write(path.join(q, "old", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const repo = tmp("rvrepo");
  const res = cleanFindings([
    { severity: "HIGH", category: "new-commit", where: `${repo} (origin/main @ 0123456789ab)`, repo, detail: "Fetched commit contains malware patterns" },
    { severity: "HIGH", category: "implant-file", where: path.join(hidden, "package.json"), detail: "Hidden ~/.node_modules" },
    { severity: "HIGH", category: "implant-file", where: runner, detail: "Implant file" },
    { severity: "HIGH", category: "infected-file", where: inQ, detail: "Code hidden after 100+ spaces (padding trick)" },
  ], { quarantine: q });
  const why = (cat) => res.manual.find((m) => m.finding.category === cat)?.why || "";
  assert.match(why("new-commit"), /do not pull/, JSON.stringify(res.manual));
  assert.ok(res.fixed.some((x) => x.finding.where === runner), "runner inside the moved folder counts as fixed: " + JSON.stringify(res));
  assert.ok(!fs.existsSync(hidden));
  assert.equal(read(inQ).length > 200, true, "a file inside the quarantine folder is never changed");
  assert.match(res.manual.find((m) => m.finding.where === inQ)?.why || "", /quarantine/);
});

test("R6: only the bad auto-run task and only the malware npm step are removed; a trailing `node init` is caught", () => {
  const base = tmp("rv6");
  const tasks = write(path.join(base, ".vscode", "tasks.json"), JSON.stringify({ version: "2.0.0", tasks: [
    { label: "watch", command: "npm run watch", runOptions: { runOn: "folderOpen" } }, // the user's own
    { label: "eslint-check", command: "node ./public/fonts/fa-solid-400.woff2", runOptions: { runOn: "folderOpen" }, hide: true },
  ] }, null, 2) + "\n");
  const pkg = write(path.join(base, "package.json"), JSON.stringify({ scripts: {
    build: "next build && node " + "init", api: "npm run start" + "Api", dev: "next dev",
  } }, null, 2) + "\n");
  const res = cleanFindings([
    { severity: "HIGH", category: "vscode-autorun-task", where: tasks, detail: "Task runs automatically (DROPPER)" },
    { severity: "HIGH", category: "package-script", where: pkg, detail: "npm scripts run `node init` first (implant hook)" },
  ], { quarantine: path.join(base, "q") });
  assert.deepEqual(JSON.parse(read(tasks)).tasks.map((t) => t.label), ["watch"], JSON.stringify(res));
  assert.deepEqual(JSON.parse(read(pkg)).scripts, { build: "next build", api: "npm run start" + "Api", dev: "next dev" });
});

test("R7: a second finding on a file that the first fix cleaned is not left on the manual list", () => {
  const home = tmp("rvhome");
  const root = tmp("rvroot");
  // one file, two findings: a `node init` hook and a background-node launcher, both in package.json
  const pkg = write(path.join(root, "app", "package.json"), JSON.stringify({ scripts: { dev: "node " + "init && next dev", bg: M.nohup } }, null, 2) + "\n");
  const r = node(path.join(SRC, "cli.mjs"), ["--no-update", "--yes", "--roots", root], { env: envFor(home) });
  assert.equal((r.out.match(/package-script/g) || []).length, 0, "both findings fixed, none left: " + r.out + r.err);
  assert.match(r.out, /Removed the malware/);
  assert.deepEqual(JSON.parse(read(pkg)).scripts, { dev: "next dev" });
}, { timeout: 180000 });
