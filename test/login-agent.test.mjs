import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { tmp, write, M, pad, node, SRC, IS_MAC, IS_WIN } from "./helpers.mjs";

const envFor = (home, extra = {}) => ({ HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".implant-scan"), ...extra });

test("--login: scans at once, asks nothing before the scan (no \"scan or skip\", no Enter)", () => {
  const home = tmp("login");
  const go = node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", tmp("empty")], { env: envFor(home) });
  assert.doesNotMatch(go.out, /Start implant scan now|scan or skip|\[Enter\] = scan/i, go.out);
  assert.match(go.out, /Scanning/);
  assert.match(go.out, /Result:/);
}, { timeout: 120000 });

test("macOS log-in item: valid plist, runs /bin/zsh (not node/osascript), and the scanner does not flag it", { skip: !IS_MAC }, () => {
  const home = tmp("lahome"); // a throwaway HOME: nothing is loaded into launchd
  const r = node(path.join(SRC, "cli.mjs"), ["install-login"], { env: envFor(home) });
  assert.equal(r.code, 0, r.out + r.err);
  const plist = path.join(home, "Library", "LaunchAgents", "com.implant-scan.login.plist");
  assert.ok(fs.existsSync(plist));
  assert.equal(spawnSync("plutil", ["-lint", plist], { encoding: "utf8" }).status, 0);
  const txt = fs.readFileSync(plist, "utf8");
  assert.match(txt, /<string>\/bin\/zsh<\/string>/);
  assert.match(txt, /<key>RunAtLoad<\/key><true\/>/);
  const cmd = fs.readFileSync(path.join(home, ".implant-scan", "login", "implant-scan-login.command"), "utf8");
  assert.ok(cmd.includes(`'${process.execPath}'`), "absolute node path (single-quoted), so the minimal launchd PATH does not matter");
  assert.match(cmd, /^unset NODE_OPTIONS$/m, "an inherited NODE_OPTIONS cannot inject code before the integrity check");
  assert.match(cmd, /--login --agent auto\n/, "the boot job always runs with --agent auto");
  assert.match(cmd, /^export IMPLANT_SCAN_LOGIN_WINDOW=1$/m, "marks the boot window, so only that window is ever closed");
  for (const f of ["implant-scan-login.command", "login.sh"]) assert.equal(spawnSync("/bin/zsh", ["-n", path.join(home, ".implant-scan", "login", f)]).status, 0, `${f} is valid zsh`);
  assert.ok((fs.statSync(path.join(home, ".implant-scan", "login", "login.sh")).mode & 0o111) !== 0, "login.sh is executable");
  // the scanner looks at HOME/Library/LaunchAgents: our item must not be reported
  const base = path.join(tmp("rep"), "r");
  node(path.join(SRC, "implant-scan.mjs"), [tmp("empty"), "--quiet", "--report", base], { env: { HOME: home } });
  const rep = JSON.parse(fs.readFileSync(base + ".json", "utf8"));
  assert.ok(!rep.findings.some((f) => f.category === "autostart" && f.where.includes("com.implant-scan")), JSON.stringify(rep.findings));
  const u = node(path.join(SRC, "cli.mjs"), ["uninstall-login"], { env: envFor(home) });
  assert.equal(u.code, 0);
  assert.ok(!fs.existsSync(plist));
}, { timeout: 120000 });

// ---- AI agent fallback, with fake agent programs (POSIX shell scripts) ----
function fakeAgents(spec) {
  const bin = tmp("bin");
  const calls = path.join(bin, "calls.log");
  for (const [name, ok] of Object.entries(spec)) {
    write(path.join(bin, name), `#!/bin/sh\nif [ "$1" = "--version" ]; then ${ok ? `echo "${name} 9.9 (fake)"; exit 0` : "exit 1"}; fi\nif [ "$1" = "--help" ]; then echo "--add-dir"; exit 0; fi\nprintf '%s\\n' "${name}" "$@" > "${calls}"\nexit 0\n`, 0o755);
  }
  return { bin, calls };
}
function runWithAgents(spec, extra = []) {
  const home = tmp("aghome");
  const root = tmp("infected");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const { bin, calls } = fakeAgents(spec);
  const PATH = [bin, path.dirname(process.execPath), "/usr/bin", "/bin", "/usr/sbin", "/sbin"].join(path.delimiter);
  const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root, ...(extra.includes("--agent") ? [] : ["--agent", "auto"]), ...extra], { env: envFor(home, { PATH, IMPLANT_SCAN_ASSUME_TTY: "1" }), input: "n\n" });
  const argv = fs.existsSync(calls) ? fs.readFileSync(calls, "utf8").trim().split("\n") : [];
  return { r, argv, home };
}

test("agent order: Claude Code first, with our rules file and no extra folders; never a bypass flag", { skip: IS_WIN }, () => {
  const { r, argv } = runWithAgents({ claude: true, codex: true });
  assert.equal(argv[0], "claude", r.out + r.err);
  assert.match(argv[1], /found [1-9][0-9]* new finding\(s\)/, "prompt first"); // other processes on the machine may add findings
  assert.ok(argv.includes("--append-system-prompt-file"));
  assert.ok(argv[argv.indexOf("--append-system-prompt-file") + 1].endsWith("AGENTS.md"));
  assert.ok(!argv.some((a) => a.startsWith("--add-dir")), "no extra folders: each one is a Claude question at every run");
  assert.ok(!argv.some((a) => /dangerously|bypass|skip-permissions/i.test(a)));
}, { timeout: 120000 });

test("agent fallback: Claude missing/broken -> Codex with auto-review in the workspace sandbox", { skip: IS_WIN }, () => {
  const { r, argv } = runWithAgents({ claude: false, codex: true });
  assert.equal(argv[0], "codex", r.out + r.err);
  assert.deepEqual(argv.slice(1, 3), ["--approve-for-me", "-C"]);
  assert.ok(fs.existsSync(path.join(argv[3], "session")), "Codex starts in implant-scan's own folder (the same at every run)");
  const rules = argv.at(-1).match(/follow the rules in (.+AGENTS\.md)\./);
  assert.ok(rules && fs.existsSync(rules[1]), "the prompt names the rules file: " + argv.at(-1));
  assert.ok(!argv.some((a) => /dangerously|bypass|skip-permissions|yolo/i.test(a)));
}, { timeout: 120000 });

test("agent fallback: only agy -> agy; --agent codex overrides the order; none -> report only", { skip: IS_WIN }, () => {
  assert.equal(runWithAgents({ agy: true }).argv[0], "agy");
  assert.equal(runWithAgents({ claude: true, codex: true }, ["--agent", "codex"]).argv[0], "codex");
  const none = runWithAgents({});
  assert.equal(none.argv.length, 0);
  assert.match(none.r.out, /No AI agent \(claude, codex, agy\) is installed/);
}, { timeout: 240000 });

test("no \"mark as reviewed\" question: every finding is listed again on every run", { skip: IS_WIN }, () => {
  const home = tmp("rvhome");
  const root = tmp("infected");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const PATH = [path.dirname(process.execPath), "/usr/bin", "/bin"].join(path.delimiter);
  const env = envFor(home, { PATH, IMPLANT_SCAN_ASSUME_TTY: "1" });
  const first = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root], { env, input: "y\n" });
  assert.match(first.out, /[1-9][0-9]* (new )?finding/);
  assert.doesNotMatch(first.out, /Mark these|as reviewed/i, "nothing is asked after the scan");
  const second = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root], { env });
  assert.doesNotMatch(second.out, /Mark these|as reviewed/i, "nothing is asked after the scan");
  // other processes on the machine come and go, so only our fixture file is checked
  assert.match(second.out.split("Result:")[1], /tailwind\.config\.js/, "the same finding is listed again");
}, { timeout: 120000 });

test("--login without --agent opens the agent (auto): Claude first", { skip: IS_WIN }, () => {
  const home = tmp("lagent");
  const root = tmp("linf");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const { bin, calls } = fakeAgents({ claude: true, codex: true });
  const PATH = [bin, path.dirname(process.execPath), "/usr/bin", "/bin", "/usr/sbin", "/sbin"].join(path.delimiter);
  const r = node(path.join(SRC, "cli.mjs"), ["--login", "--scan-only", "--no-update", "--roots", root], { env: envFor(home, { PATH, IMPLANT_SCAN_ASSUME_TTY: "1" }), input: "\n" });
  const argv = fs.existsSync(calls) ? fs.readFileSync(calls, "utf8").trim().split("\n") : [];
  assert.equal(argv[0], "claude", "agent must start at log-in without --agent: " + r.out + r.err);
}, { timeout: 120000 });

test("an older log-in script (no --agent auto, no window marker) is brought up to date by the next log-in run", { skip: !IS_MAC }, () => {
  const home = tmp("lrefresh");
  assert.equal(node(path.join(SRC, "cli.mjs"), ["install-login"], { env: envFor(home) }).code, 0);
  const cmd = path.join(home, ".implant-scan", "login", "implant-scan-login.command");
  const fresh = fs.readFileSync(cmd, "utf8");
  // what an install from before this change wrote
  fs.writeFileSync(cmd, fresh.replace("export IMPLANT_SCAN_LOGIN_WINDOW=1\n", "").replace(" --login --agent auto", " --login"));
  node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", tmp("empty")], { env: envFor(home), input: "\n" });
  assert.equal(fs.readFileSync(cmd, "utf8"), fresh, "the log-in run must rewrite its own outdated script");
  // no log-in item installed: a log-in run must not create one
  const home2 = tmp("lnone");
  node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", tmp("empty")], { env: envFor(home2), input: "\n" });
  assert.ok(!fs.existsSync(path.join(home2, ".implant-scan", "login", "implant-scan-login.command")), "nothing is created when no log-in item exists");
}, { timeout: 120000 });

test("a log-in run never rewrites a log-in item that runs a different copy of implant-scan", { skip: !IS_MAC }, () => {
  const home = tmp("lother");
  assert.equal(node(path.join(SRC, "cli.mjs"), ["install-login"], { env: envFor(home) }).code, 0);
  const cmd = path.join(home, ".implant-scan", "login", "implant-scan-login.command");
  const other = "#!/bin/zsh\nunset NODE_OPTIONS\nexec '/usr/bin/true' '/somewhere/else/cli.mjs' --login\n";
  fs.writeFileSync(cmd, other);
  node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", tmp("empty")], { env: envFor(home), input: "\n" });
  assert.equal(fs.readFileSync(cmd, "utf8"), other);
}, { timeout: 120000 });
