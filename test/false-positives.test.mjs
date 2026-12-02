// False positives found by the AI agent are remembered (implant-scan adds them, never the agent), every report lists
// them, `unallow` undoes one; the agent always starts in the same folder (Claude asks "trust this folder?" once ever);
// and all of it works whatever the user, folder or computer name is (spaces, accents, apostrophes, &, $).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { tmp, write, M, pad, node, SRC, IS_WIN } from "./helpers.mjs";

const ODD = "José O'Brien & Ü $x"; // a user / folder name with everything that breaks quoting or matching

/** A fake `claude`: records its folder and arguments, then writes the false positives file as FAKE_MODE says. */
function fakeClaude() {
  const bin = tmp("fpbin");
  const js = write(path.join(bin, "fake-claude.mjs"), `import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto";
const a = process.argv.slice(2);
if (a[0] === "--version") { console.log("claude 9 (fake)"); process.exit(0); }
if (a[0] === "--help") { console.log('  --permission-mode <mode>  (choices: "acceptEdits", "auto", "manual", "plan")'); process.exit(0); }
fs.appendFileSync(process.env.FAKE_CALLS, JSON.stringify({ cwd: process.cwd(), argv: a }) + "\\n");
const session = process.env.IMPLANT_SCAN_SESSION, mode = process.env.FAKE_MODE || "mark";
const rep = JSON.parse(fs.readFileSync(path.join(session, "report.json"), "utf8"));
const files = rep.findings.map((f) => f.where).filter((w) => { try { return fs.statSync(w).isFile(); } catch { return false; } });
const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
const marks = mode === "none" ? null
  : mode === "badsha" ? files.map((f) => ({ path: f, sha256: "0".repeat(64), reason: "test" }))
  : mode === "other" ? [{ path: process.env.FAKE_OTHER, sha256: sha(process.env.FAKE_OTHER), reason: "not flagged" }]
  : files.map((f) => ({ path: f.normalize("NFC"), sha256: sha(f).toUpperCase(), reason: "own clean-up script, search terms only" }));
if (marks) fs.writeFileSync(path.join(session, "false-positives.json"), JSON.stringify(marks, null, 2));
`);
  if (IS_WIN) write(path.join(bin, "claude.cmd"), `@echo off\r\n"${process.execPath}" "${js}" %*\r\n`);
  else write(path.join(bin, "claude"), `#!/bin/sh\nexec "${process.execPath}" "${js}" "$@"\n`, 0o755);
  return bin;
}

function setup(name = "fp") {
  const home = tmp(`${name} ${ODD}`);
  const root = tmp(`${name}root ${ODD}`);
  // the flagged file's own name is stored DECOMPOSED (NFD, as macOS may keep it); the agent writes it composed (NFC)
  const file = write(path.join(root, "scrïpts".normalize("NFD"), "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const calls = path.join(tmp("fpcalls"), "calls.jsonl");
  const env = { HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is"), PATH: fakeClaude() + path.delimiter + process.env.PATH, IMPLANT_SCAN_ASSUME_TTY: "1", FAKE_CALLS: calls };
  const run = (extra = {}, args = ["--agent", "claude"]) => node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root, ...args], { env: { ...env, ...extra }, input: "n\n" });
  const allowlist = () => (JSON.parse(fs.readFileSync(path.join(home, ".is", "allowlist.json"), "utf8")).sha256 || []);
  const lastReport = () => {
    const dir = path.join(home, "Desktop", "implant-scan-reports");
    const base = fs.readdirSync(dir).filter((f) => f.endsWith("-all.json")).sort().at(-1).replace(/-all\.json$/, "");
    return { json: JSON.parse(fs.readFileSync(path.join(dir, base + "-all.json"), "utf8")), txt: fs.readFileSync(path.join(dir, base + ".txt"), "utf8") };
  };
  const callsLog = () => fs.readFileSync(calls, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  return { home, root, file, env, run, allowlist, lastReport, callsLog };
}
const flagged = (rep, file) => rep.findings.some((f) => f.where.normalize("NFC") === file.normalize("NFC"));

test("a false positive marked by the agent is remembered: not flagged again, listed in every report, unallow undoes it", () => {
  const s = setup();
  const r1 = s.run();
  assert.match(r1.out, /Marked as false positive/, r1.out + r1.err);
  assert.equal(s.allowlist().length, 1, "added to the trusted list");
  assert.equal(s.allowlist()[0].by, "agent");
  assert.match(s.allowlist()[0].reason, /own clean-up script/);
  // next run: the file is not flagged, but the report still lists it (nothing hidden)
  s.run({ FAKE_MODE: "none" });
  const rep = s.lastReport();
  assert.ok(!flagged(rep.json, s.file), "flagged again: " + JSON.stringify(rep.json.findings));
  assert.equal(rep.json.falsePositives.length, 1, JSON.stringify(rep.json.falsePositives));
  assert.match(rep.txt, /Marked as false positive \(1\)/);
  assert.ok(rep.txt.normalize("NFC").includes(s.file.normalize("NFC")), "the txt report names the file");
  // the file changes: checked again
  fs.appendFileSync(s.file, "// edited\n");
  s.run({ FAKE_MODE: "none" });
  assert.ok(flagged(s.lastReport().json, s.file), "a changed file must be flagged again");
  // undo
  fs.writeFileSync(s.file, "module.exports = {};" + pad(199) + M.bx + "\n");
  s.run(); // marked again
  assert.ok(!flagged(s.lastReport().json, s.file));
  const u = node(path.join(SRC, "cli.mjs"), ["unallow", s.file.normalize("NFC")], { env: s.env });
  assert.equal(u.code, 0, u.out + u.err);
  assert.match(u.out, /Removed .+ from the trusted list/);
  s.run({ FAKE_MODE: "none" });
  assert.ok(flagged(s.lastReport().json, s.file), "flagged again after unallow");
});

test("marks are refused when the file was not flagged in that session, or changed since the agent read it", () => {
  const s = setup("fpbad");
  const r1 = s.run({ FAKE_MODE: "badsha" });
  assert.match(r1.out, /Not marked as false positive: .+changed since the agent read it/, r1.out);
  const other = write(path.join(s.root, "harmless.js"), "console.log(1)\n");
  const r2 = s.run({ FAKE_MODE: "other", FAKE_OTHER: other });
  assert.match(r2.out, /Not marked as false positive: .+not flagged in that session's report/, r2.out);
  assert.ok(!fs.existsSync(path.join(s.home, ".is", "allowlist.json")) || s.allowlist().length === 0, "nothing trusted");
});

test("marks from a session whose window was closed are added at the next run", () => {
  const s = setup("fpclosed");
  s.run({ FAKE_MODE: "none" });
  const sessions = path.join(s.home, ".is", "session");
  const last = fs.readdirSync(sessions).sort().at(-1);
  const sha = crypto.createHash("sha256").update(fs.readFileSync(s.file)).digest("hex");
  write(path.join(sessions, last, "false-positives.json"), JSON.stringify([{ path: s.file, sha256: sha, reason: "closed window" }]));
  const r = s.run({ FAKE_MODE: "none" }, []); // no agent this time
  assert.match(r.out, /Marked as false positive/, r.out);
  assert.ok(!flagged(s.lastReport().json, s.file));
  assert.ok(fs.existsSync(path.join(sessions, last, "false-positives.applied.json")), "applied once, not again");
});

test("the agent starts in the same folder at every run (implant-scan's own), with the report copied in and no --add-dir", () => {
  const s = setup("fpcwd");
  s.run({ FAKE_MODE: "none" });
  s.run({ FAKE_MODE: "none" });
  const calls = s.callsLog();
  assert.equal(calls.length, 2);
  const own = fs.realpathSync(path.join(s.home, ".is"));
  for (const c of calls) {
    assert.equal(fs.realpathSync(c.cwd), own, "same folder every run, so Claude asks 'trust this folder?' only once");
    assert.ok(!c.argv.some((x) => x.startsWith("--add-dir")), "no extra folder questions: " + JSON.stringify(c.argv));
    assert.match(c.argv[0], new RegExp(`Read the report .+session.+report\\.json`), c.argv[0]);
  }
});
