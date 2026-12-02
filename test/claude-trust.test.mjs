// Claude Code asks "Quick safety check: trust this folder?" the first time it starts in a folder. implant-scan marks
// ONLY its own folder as trusted in ~/.claude.json (the way Claude Code's docs give for trusting a folder by hand:
// projects["<folder>"].hasTrustDialogAccepted = true), right before it opens Claude, so the question never appears.
// Checked against the real Claude Code 2.1.334 on 2 Dec 2026: with the mark, no question (private/evidence/34a).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { tmp, write, M, pad, node, SRC, IS_WIN } from "./helpers.mjs";

/** A fake `claude` that saves, at the moment it starts, what ~/.claude.json says about its own folder. */
function fakeClaude(home) {
  const bin = tmp("trbin");
  const js = write(path.join(bin, "fake-claude.mjs"), `import fs from "node:fs";
const a = process.argv.slice(2);
if (a[0] === "--version") { console.log("claude 9 (fake)"); process.exit(0); }
if (a[0] === "--help") { console.log('  --permission-mode <mode>  (choices: "acceptEdits", "auto", "manual", "plan")'); process.exit(0); }
let j = null; try { j = JSON.parse(fs.readFileSync(${JSON.stringify(path.join(home, ".claude.json"))}, "utf8")); } catch {}
fs.writeFileSync(process.env.FAKE_OUT, JSON.stringify({ cwd: process.cwd(), claudeJson: j }));
`);
  if (IS_WIN) write(path.join(bin, "claude.cmd"), `@echo off\r\n"${process.execPath}" "${js}" %*\r\n`);
  else write(path.join(bin, "claude"), `#!/bin/sh\nexec "${process.execPath}" "${js}" "$@"\n`, 0o755);
  return bin;
}
function run(home, agent = "claude", extraEnv = {}) {
  const root = tmp("trroot");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const out = path.join(tmp("trout"), "seen.json");
  const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root, "--agent", agent], {
    env: { HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is"), PATH: fakeClaude(home) + path.delimiter + process.env.PATH, IMPLANT_SCAN_ASSUME_TTY: "1", FAKE_OUT: out, ...extraEnv },
    input: "n\n",
  });
  const seen = fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, "utf8")) : null;
  return { r, root, seen };
}
// how Claude Code writes a folder in ~/.claude.json: the real path, with / also on Windows
const keyOf = (dir) => { const k = fs.realpathSync.native(dir); return IS_WIN ? k.replace(/\\/g, "/") : k; };

test("implant-scan's own folder is marked trusted before Claude starts; everything else in .claude.json is kept", () => {
  const home = tmp("trhome");
  const before = { numStartups: 7, userID: "abc", projects: { "/some/other/project": { allowedTools: ["Read"], hasTrustDialogAccepted: false } } };
  write(path.join(home, ".claude.json"), JSON.stringify(before, null, 2));
  const { r, root, seen } = run(home);
  assert.ok(seen, "fake claude did not start: " + r.out + r.err);
  const own = keyOf(path.join(home, ".is"));
  assert.equal(keyOf(seen.cwd), own, "Claude starts in implant-scan's own folder");
  assert.equal(seen.claudeJson.projects[own]?.hasTrustDialogAccepted, true, "marked BEFORE Claude started: " + JSON.stringify(seen.claudeJson.projects));
  assert.deepEqual(seen.claudeJson.projects["/some/other/project"], before.projects["/some/other/project"], "other projects untouched");
  assert.equal(seen.claudeJson.numStartups, 7);
  assert.equal(seen.claudeJson.userID, "abc");
  assert.ok(!Object.keys(seen.claudeJson.projects).some((k) => k.startsWith(keyOf(root))), "the infected folder is never marked");
  assert.ok(!fs.readdirSync(home).some((f) => f.startsWith(".claude.json.")), "no temporary file left next to .claude.json");
});

test("an existing entry for implant-scan's folder keeps its other fields; only the trust mark is added", () => {
  const home = tmp("trhome2");
  fs.mkdirSync(path.join(home, ".is"), { recursive: true });
  const own = keyOf(path.join(home, ".is"));
  write(path.join(home, ".claude.json"), JSON.stringify({ projects: { [own]: { allowedTools: ["Bash(ls:*)"], lastCost: 1.5 } } }, null, 2));
  const { seen } = run(home);
  assert.deepEqual(seen.claudeJson.projects[own], { allowedTools: ["Bash(ls:*)"], lastCost: 1.5, hasTrustDialogAccepted: true });
});

test("no .claude.json yet (Claude Code never ran): nothing is created; a broken one is never touched", () => {
  const home = tmp("trhome3");
  run(home);
  assert.ok(!fs.existsSync(path.join(home, ".claude.json")), "must not create Claude's file");
  const home2 = tmp("trhome4");
  const broken = '{"projects": {"x": ';
  write(path.join(home2, ".claude.json"), broken);
  const { seen } = run(home2);
  assert.ok(seen, "Claude still starts");
  assert.equal(fs.readFileSync(path.join(home2, ".claude.json"), "utf8"), broken, "broken file left exactly as it was");
});

test("only for Claude: --agent none or another agent does not touch .claude.json", () => {
  const home = tmp("trhome5");
  const txt = JSON.stringify({ projects: {} }, null, 2);
  write(path.join(home, ".claude.json"), txt);
  run(home, "none");
  assert.equal(fs.readFileSync(path.join(home, ".claude.json"), "utf8"), txt);
});

test("CLAUDE_CONFIG_DIR set: the mark goes into that folder's .claude.json (where Claude Code reads it), not the home one", () => {
  const home = tmp("trhome6");
  const cfg = tmp("trcfg");
  const homeTxt = JSON.stringify({ projects: {} }, null, 2);
  write(path.join(home, ".claude.json"), homeTxt);
  write(path.join(cfg, ".claude.json"), JSON.stringify({ projects: {} }, null, 2));
  run(home, "claude", { CLAUDE_CONFIG_DIR: cfg });
  const j = JSON.parse(fs.readFileSync(path.join(cfg, ".claude.json"), "utf8"));
  assert.equal(j.projects[keyOf(path.join(home, ".is"))]?.hasTrustDialogAccepted, true, JSON.stringify(j));
  assert.equal(fs.readFileSync(path.join(home, ".claude.json"), "utf8"), homeTxt, "home .claude.json untouched");
});
