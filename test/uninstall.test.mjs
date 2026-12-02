// install -> use (scan, clean-up, an AI agent session) -> uninstall must leave the home folder EXACTLY as it was.
// The registry, the user PATH and launchd are not redirected by a fake HOME: on Windows these tests pass
// --no-path/--no-login (the real-registry check is a separate proof run), elsewhere the log-in item gets a test name.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmp, write, M, pad, node, SRC, IS_WIN } from "./helpers.mjs";

const sleep = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const waitFor = (cond, ms = 15000) => { const end = Date.now() + ms; while (Date.now() < end) { if (cond()) return true; sleep(250); } return cond(); };

/** Every file and folder under dir, with a hash of each file: two equal snapshots = nothing added, changed or left.
 *  A folder that can't be read (on macOS/Linux a locked quarantine folder is chmod 000) is listed as "locked". */
function snapshot(dir) {
  const out = {};
  const walk = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); }
    catch (e) { if (e.code !== "EACCES" && e.code !== "EPERM") throw e; out[path.relative(dir, d).split(path.sep).join("/") + "/"] = "locked"; return; }
    for (const e of entries) {
      const f = path.join(d, e.name);
      const rel = path.relative(dir, f).split(path.sep).join("/");
      if (e.isDirectory()) { out[rel + "/"] = "dir"; walk(f); }
      else out[rel] = crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex").slice(0, 16);
    }
  };
  walk(dir);
  return out;
}
const diff = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => a[k] !== b[k]).sort().map((k) => `${k in a ? (k in b ? "changed" : "REMOVED") : "LEFT BEHIND"}: ${k}`);

/** A home folder as a real user has it: an AppData\Local, and Claude Code with its own unrelated data. */
function fakeHome() {
  const home = tmp("unhome");
  const local = path.join(home, "AppData", "Local");
  fs.mkdirSync(local, { recursive: true });
  write(path.join(home, ".claude", "projects", "D--my-project", "11111111-2222-3333-4444-555555555555.jsonl"), '{"x":1}\n');
  write(path.join(home, ".claude", "history.jsonl"), JSON.stringify({ display: "hi", project: path.join(home, "my-project"), sessionId: "11111111-2222-3333-4444-555555555555" }) + "\n");
  write(path.join(home, ".claude.json"), JSON.stringify({ numStartups: 3, projects: { [path.join(home, "my-project").replace(/\\/g, "/")]: { allowedTools: [] } } }, null, 2));
  const env = { HOME: home, USERPROFILE: home, LOCALAPPDATA: local, IMPLANT_SCAN_HOME: "", IMPLANT_SCAN_TEST_LOGIN_NAME: "test", CLAUDE_CONFIG_DIR: "" };
  delete env.IMPLANT_SCAN_HOME;
  return { home, env, dest: IS_WIN ? path.join(local, "implant-scan") : path.join(home, ".implant-scan") };
}

/** A fake `claude` that records a session the way Claude Code does (folder names and fields copied from a real one). */
function fakeClaudeBin(home) {
  const bin = tmp("unbin");
  const js = write(path.join(bin, "fake-claude.mjs"), `import fs from "node:fs"; import path from "node:path";
const a = process.argv.slice(2);
if (a[0] === "--version") { console.log("claude 9.9 (fake)"); process.exit(0); }
if (a[0] === "--help") { console.log('  --permission-mode <mode>  (choices: "acceptEdits", "auto", "manual", "plan")'); process.exit(0); } // like the real one: help only, no session
const home = ${JSON.stringify(home)}, cwd = process.cwd(), id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const proj = path.join(home, ".claude", "projects", cwd.replace(/[^a-zA-Z0-9]/g, "-"));
fs.mkdirSync(path.join(proj, "memory"), { recursive: true }); fs.writeFileSync(path.join(proj, id + ".jsonl"), "{}\\n");
for (const d of ["file-history", "session-env"]) { fs.mkdirSync(path.join(home, ".claude", d, id), { recursive: true }); fs.writeFileSync(path.join(home, ".claude", d, id, "x"), "x"); }
fs.appendFileSync(path.join(home, ".claude", "history.jsonl"), JSON.stringify({ display: a[0], project: cwd, sessionId: id }) + "\\n");
const cj = path.join(home, ".claude.json"); const j = JSON.parse(fs.readFileSync(cj, "utf8")); j.projects[cwd.replace(/\\\\/g, "/")] = { allowedTools: [] }; fs.writeFileSync(cj, JSON.stringify(j, null, 2));
`);
  if (IS_WIN) write(path.join(bin, "claude.cmd"), `@echo off\r\n"${process.execPath}" "${js}" %*\r\n`);
  else write(path.join(bin, "claude"), `#!/bin/sh\nexec "${process.execPath}" "${js}" "$@"\n`, 0o755);
  return bin;
}

function installAndUse() {
  const s = fakeHome();
  // the installer saves the agents it finds: it must find only the fake one (never the real Claude Code)
  const PATH = fakeClaudeBin(s.home) + path.delimiter + process.env.PATH.split(path.delimiter).filter((d) => !fs.existsSync(path.join(d, IS_WIN ? "claude.exe" : "claude")) && !fs.existsSync(path.join(d, "claude.cmd"))).join(path.delimiter);
  s.env.PATH = PATH;
  // what Windows / PowerShell create on first use under a new profile (every real PC has them): before the snapshot
  node(path.join(SRC, "implant-scan.mjs"), [tmp("warm"), "--quiet", "--report", path.join(tmp("warmrep"), "r")], { env: s.env });
  const before = snapshot(s.home);
  const i = node(path.join(SRC, "install.mjs"), ["--dev", "--yes", "--no-path", ...(IS_WIN ? ["--no-login"] : [])], { env: s.env });
  assert.equal(i.code, 0, i.out + i.err);
  const fakeBin = PATH.split(path.delimiter)[0];
  const saved = JSON.parse(fs.readFileSync(path.join(s.dest, "config.json"), "utf8")).agents.claude;
  assert.ok(saved && path.dirname(saved) === fakeBin, "installer saved the FAKE claude, not the real one: " + saved);
  // use it: an infected folder (clean-up fills the quarantine, a locked folder too) and an AI agent session
  const root = tmp("unroot");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  write(path.join(root, "app", "notes.js"), "const sample = '" + M.loaderTag.replace(/'/g, '"') + "';\n"); // left for a manual check -> agent
  write(path.join(s.home, ".node_modules", "package.json"), '{"dependencies":{"socket.io-client":"4"}}');
  write(path.join(s.home, ".node_modules", M.runnerName), "x\n");
  const c = node(path.join(s.dest, "cli.mjs"), ["--no-update", "--roots", root, "--agent", "claude"], { env: { ...s.env, PATH, IMPLANT_SCAN_ASSUME_TTY: "1" }, input: "n\n" });
  assert.match(c.out, /Removed the malware/, c.out + c.err);
  assert.match(c.out, /Opening claude/, "the agent ran: " + c.out);
  assert.ok(fs.readdirSync(path.join(s.home, ".claude", "projects")).some((d) => /-implant-scan$/.test(d)), "agent left its records (it runs in implant-scan's own folder)");
  return { ...s, before };
}
function runCommand(s, args) {
  const shim = IS_WIN ? path.join(s.dest, "bin", "implant-scan.cmd") : path.join(s.home, ".local", "bin", "implant-scan");
  assert.ok(fs.existsSync(shim), "the installed command exists: " + shim);
  const r = IS_WIN
    ? spawnSync(process.env.ComSpec || "cmd.exe", ["/d", "/s", "/c", `""${shim}" ${args.join(" ")}"`], { env: { ...process.env, ...s.env }, encoding: "utf8", windowsVerbatimArguments: true, timeout: 120000 })
    : spawnSync("/bin/sh", [shim, ...args], { env: { ...process.env, ...s.env }, encoding: "utf8", timeout: 120000 });
  return { code: r.status, out: (r.stdout || "") + (r.stderr || "") };
}

test("install -> use -> uninstall leaves the home folder exactly as it was (agent records too, the user's own kept)", () => {
  const s = installAndUse();
  const r = runCommand(s, ["uninstall", ...(IS_WIN ? ["--no-path", "--no-login"] : [])]);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /implant-scan is uninstalled/);
  assert.doesNotMatch(r.out, /batch file cannot be found|cannot find the path|could not remove/i, r.out);
  assert.ok(waitFor(() => !fs.existsSync(s.dest)), "install folder gone");
  assert.deepEqual(diff(s.before, snapshot(s.home)), [], "nothing left behind, nothing of the user's removed");
}, { timeout: 300000 });

test("uninstall --keep-quarantine keeps only the quarantine (still locked)", () => {
  const s = installAndUse();
  const r = runCommand(s, ["uninstall", "--keep-quarantine", ...(IS_WIN ? ["--no-path", "--no-login"] : [])]);
  assert.equal(r.code, 0, r.out);
  assert.ok(waitFor(() => fs.existsSync(s.dest) && fs.readdirSync(s.dest).join(",") === "quarantine"), "only the quarantine is left: " + (fs.existsSync(s.dest) ? fs.readdirSync(s.dest) : "-"));
  const left = diff(s.before, snapshot(s.home)).filter((l) => !l.includes("/quarantine/") && !/implant-scan\/(quarantine\/)?$|\.implant-scan\/$/.test(l));
  assert.deepEqual(left, [], "only quarantine paths differ");
}, { timeout: 300000 });

test("installing again after an uninstall works", () => {
  const s = installAndUse();
  assert.equal(runCommand(s, ["uninstall", ...(IS_WIN ? ["--no-path", "--no-login"] : [])]).code, 0);
  assert.ok(waitFor(() => !fs.existsSync(s.dest)));
  const again = node(path.join(SRC, "install.mjs"), ["--dev", "--yes", "--no-path", "--no-login"], { env: s.env });
  assert.equal(again.code, 0, again.out + again.err);
  assert.ok(fs.existsSync(path.join(s.dest, "cli.mjs")));
}, { timeout: 300000 });
