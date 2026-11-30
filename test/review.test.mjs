// Regression tests for the independent review (23 Nov 2026). Each test reproduces one reported problem.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { tmp, write, M, pad, node, scan, SRC, ROOT, gitEnv, git, IS_WIN } from "./helpers.mjs";

// ---------- shared: signed install + fake GitHub ----------
function project(keyPair = crypto.generateKeyPairSync("ed25519")) {
  const dir = tmp("proj");
  fs.cpSync(path.join(ROOT, "src"), path.join(dir, "src"), { recursive: true });
  fs.cpSync(path.join(ROOT, "scripts"), path.join(dir, "scripts"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "public-key.pem"), keyPair.publicKey.export({ type: "spki", format: "pem" }));
  fs.writeFileSync(path.join(dir, "src", "release.json"), JSON.stringify({ owner: "testowner", repo: "implant-scan" }));
  const key = write(path.join(tmp("key"), "release.key"), keyPair.privateKey.export({ type: "pkcs8", format: "pem" }));
  return { dir, key };
}
function release(proj, version) {
  const out = path.join(proj.dir, "dist");
  const r = node(path.join(proj.dir, "scripts", "release.mjs"), ["--version", version, "--key", proj.key, "--out", out]);
  assert.equal(r.code, 0, r.out + r.err);
  return path.join(out, `v${version}`);
}
function install(relDir, home) {
  const r = node(path.join(relDir, "install.mjs"), ["--yes", "--no-login", "--no-path"], { env: { HOME: home, USERPROFILE: home, LOCALAPPDATA: path.join(home, "AppData", "Local") } });
  assert.equal(r.code, 0, r.out + r.err);
  return IS_WIN ? path.join(home, "AppData", "Local", "implant-scan") : path.join(home, ".implant-scan");
}
function runCli(script, home, args, env = {}) {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [script, ...args], { env: { ...process.env, HOME: home, USERPROFILE: home, LOCALAPPDATA: path.join(home, "AppData", "Local"), ...env } });
    let out = ""; c.stdout.on("data", (d) => (out += d)); c.stderr.on("data", (d) => (out += d));
    c.on("close", (code) => resolve({ code, out }));
  });
}
/** Fake GitHub serving arbitrary JSON + files (lets a test act as an attacker who controls the release). */
async function fakeGitHub(latest, files) {
  const srv = http.createServer((req, res) => {
    const base = `http://127.0.0.1:${srv.address().port}`;
    if (req.url === "/repos/testowner/implant-scan/releases/latest") {
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify(latest(base)));
    }
    const m = req.url.match(/^\/dl\/(.+)$/);
    if (m && files[decodeURIComponent(m[1])] !== undefined) return res.end(files[decodeURIComponent(m[1])]);
    res.statusCode = 404; res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { srv, base: `http://127.0.0.1:${srv.address().port}` };
}

test("C1: an unsigned manifest cannot make the updater write files outside its staging folder", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  const evilName = "../../../planted.txt";
  const files = { "manifest.json": JSON.stringify({ version: "1.1.0", files: { [evilName]: "x" } }), "manifest.json.sig": "AAAA", [evilName]: "ATTACKER" };
  const gh = await fakeGitHub((b) => ({ tag_name: "v1.1.0", assets: Object.keys(files).map((n) => ({ name: n, browser_download_url: `${b}/dl/${encodeURIComponent(n)}` })) }), files);
  try {
    const r = await runCli(path.join(inst, "cli.mjs"), home, ["--scan-only", "--yes", "--roots", tmp("empty")], { IMPLANT_SCAN_API_BASE: gh.base });
    assert.match(r.out, /Update refused/);
    const planted = [path.join(home, "planted.txt"), path.join(path.dirname(inst), "planted.txt"), path.join(inst, "planted.txt")];
    for (const f of planted) assert.ok(!fs.existsSync(f), `file written outside staging: ${f}`);
  } finally { gh.srv.close(); }
});

test("C1: a malicious release tag cannot delete folders (path traversal in tag_name)", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  const victim = write(path.join(home, "Documents", "thesis.docx"), "precious");
  const gh = await fakeGitHub(() => ({ tag_name: "v9.9.9/../../../Documents", assets: [] }), {});
  try {
    const r = await runCli(path.join(inst, "cli.mjs"), home, ["--scan-only", "--yes", "--roots", tmp("empty")], { IMPLANT_SCAN_API_BASE: gh.base });
    assert.ok(fs.existsSync(victim), "Documents must not be touched: " + r.out);
    assert.match(r.out, /Update refused: release tag .* is not a plain version/);
  } finally { gh.srv.close(); }
});

test("H5: an installed copy whose manifest.json was deleted refuses to run (not 'dev mode')", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  fs.rmSync(path.join(inst, "manifest.json"));
  const r = await runCli(path.join(inst, "cli.mjs"), home, ["--scan-only", "--yes", "--no-update", "--roots", tmp("empty")]);
  assert.equal(r.code, 3, r.out);
  assert.doesNotMatch(r.out, /development copy/);
});

test("H5: a previous/ folder signed with a different key is never run as the fallback", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  const evilProj = project(); // attacker's own key
  fs.appendFileSync(path.join(evilProj.dir, "src", "cli.mjs"), "\nconsole.log('ATTACKER-PREVIOUS-RAN');\n");
  fs.cpSync(release(evilProj, "1.0.0"), path.join(inst, "previous"), { recursive: true });
  fs.appendFileSync(path.join(inst, "implant-scan.mjs"), "\n// tampered\n");
  const r = await runCli(path.join(inst, "cli.mjs"), home, ["--scan-only", "--yes", "--no-update", "--roots", tmp("empty")]);
  assert.doesNotMatch(r.out, /ATTACKER-PREVIOUS-RAN/);
  assert.equal(r.code, 3, r.out);
});

// ---------- git ----------
function repoSetup() {
  const home = tmp("rgit");
  const env = gitEnv(home);
  const origin = path.join(home, "origin.git");
  git(home, ["init", "-q", "--bare", "-b", "main", origin], env);
  const work = path.join(home, "work", "app");
  git(home, ["clone", "-q", origin, work], env);
  write(path.join(work, "README.md"), "hello\n");
  git(work, ["add", "."], env); git(work, ["commit", "-q", "-m", "init"], env); git(work, ["push", "-q", "-u", "origin", "main"], env);
  const attacker = path.join(home, "attacker");
  git(home, ["clone", "-q", origin, attacker], env);
  const poison = (file, body, msg = "chore: update") => {
    git(attacker, ["pull", "-q", "origin", "main"], env);
    write(path.join(attacker, file), body);
    git(attacker, ["add", "--", file], env); git(attacker, ["commit", "-q", "-m", msg], env); git(attacker, ["push", "-q", "origin", "main"], env);
  };
  return { home, env, origin, work, attacker, poison };
}
const cliEnv = (home, env, extra = {}) => ({ ...env, HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".implant-scan"), ...extra });
const cliRun = (home, env, args, input = "", extra = {}) => node(path.join(SRC, "cli.mjs"), ["--no-update", "--roots", path.join(home, "work"), ...args], { env: cliEnv(home, env, extra), input });

test("H2: a poisoned commit already fetched by someone else (IDE, manual git fetch) is still checked", () => {
  const s = repoSetup();
  s.poison("tailwind.config.js", "module.exports = {};" + pad(199) + M.bx + "\n");
  git(s.work, ["fetch", "-q", "origin"], s.env); // fetched BEFORE implant-scan runs
  const r = cliRun(s.home, s.env, ["--prune-only", "--yes"]);
  assert.equal(r.code, 2, r.out + r.err);
  assert.match(r.out, /NEW COMMIT origin\/main/);
});

test("H2: an unreviewed poisoned commit is raised again on the next run, and shows in the full-run verdict", () => {
  const s = repoSetup();
  s.poison("tailwind.config.js", "module.exports = {};" + pad(199) + M.bx + "\n");
  const first = cliRun(s.home, s.env, ["--prune-only", "--yes"]);
  assert.equal(first.code, 2, first.out);
  const second = cliRun(s.home, s.env, ["--git", "--yes"]); // full run: git steps + scan
  assert.match(second.out, /new-commit/, second.out);
  assert.match(second.out, /Result: LIKELY INFECTED/, "verdict must count git hits: " + second.out);
});

test("H1: reviewing one poisoned commit does not hide a different, later one on the same branch", () => {
  const s = repoSetup();
  s.poison("tailwind.config.js", "module.exports = {};" + pad(199) + M.bx + "\n");
  // --agent none, so the PATH can stay complete (on Windows, git lives in folders a hand-made PATH would miss)
  const tty = { IMPLANT_SCAN_ASSUME_TTY: "1" };
  const first = cliRun(s.home, s.env, ["--git", "--agent", "none"], "\ny\n", tty); // Enter = run git steps, y = mark reviewed
  assert.match(first.out, /new-commit/, first.out);
  s.poison("postcss.config.mjs", "export default {};" + pad(150) + M.loaderTag + "\n", "chore: tweak");
  const second = cliRun(s.home, s.env, ["--git", "--agent", "none"], "\nn\n", tty);
  assert.match(second.out, /new-commit[^\n]*\n[^\n]*postcss\.config\.mjs|postcss\.config\.mjs/, "the new poisoned commit must be raised: " + second.out);
  assert.doesNotMatch(second.out, /Nothing new since your last review/);
});

test("H3: pathspec-magic file names and a 'binary' .gitattributes do not hide a poisoned file", () => {
  const s = repoSetup();
  // attacker commits a file literally named like a pathspec exclusion, next to the payload
  git(s.attacker, ["pull", "-q", "origin", "main"], s.env);
  // git grep <commit> takes attributes from the WORKING TREE, not from the commit it searches. So the 'binary' rule
  // only bites when the victim's checkout has it (common in projects that ship fonts); the attacker's copy alone does nothing.
  write(path.join(s.work, ".gitattributes"), "*.woff2 binary\n");
  write(path.join(s.attacker, "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  write(path.join(s.attacker, ".gitattributes"), "*.woff2 binary\n");
  write(path.join(s.attacker, "public", "fonts", "fa-solid-400.woff2"), M.loaderTag + "\n");
  git(s.attacker, ["add", "-A"], s.env);
  // Added straight to the index: Windows forbids ':' in file names, but an attacker on macOS/Linux can push it,
  // and a Windows victim's scan still reads the fetched commit. protectNTFS is off only in the attacker's repo.
  const blob = write(path.join(tmp("blob"), "b.txt"), "x\n");
  const sha = git(s.attacker, ["hash-object", "-w", blob], s.env);
  git(s.attacker, ["-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo", `100644,${sha},:(exclude)tailwind.config.js`], s.env);
  git(s.attacker, ["commit", "-q", "-m", "assets"], s.env); git(s.attacker, ["push", "-q", "origin", "main"], s.env);
  assert.match(git(s.attacker, ["ls-tree", "--name-only", "HEAD"], s.env), /^:\(exclude\)tailwind\.config\.js$/m);
  const r = cliRun(s.home, s.env, ["--prune-only", "--yes"]);
  assert.match(r.out, /NEW COMMIT[^\n]*tailwind\.config\.js/, r.out);
  // ":1:" = the matching line is shown. Without git grep -a, git only prints "Binary file ... matches".
  assert.match(r.out, /NEW COMMIT[^\n]*fa-solid-400\.woff2:1:/, r.out);
});

test("H4: repo-local hooks never run during the git steps", { skip: IS_WIN }, () => {
  const s = repoSetup();
  const marker = path.join(s.home, "HOOK-RAN");
  for (const h of ["reference-transaction", "post-checkout", "pre-auto-gc"]) write(path.join(s.work, ".git", "hooks", h), `#!/bin/sh\necho ran >> "${marker}"\n`, 0o755);
  git(s.work, ["checkout", "-q", "-b", "gone-branch"], s.env); git(s.work, ["push", "-q", "-u", "origin", "gone-branch"], s.env); git(s.work, ["checkout", "-q", "main"], s.env);
  fs.rmSync(marker, { force: true });
  git(s.origin, ["branch", "-D", "gone-branch"], s.env);
  s.poison("x.txt", "y\n");
  cliRun(s.home, s.env, ["--prune-only", "--yes"]);
  assert.ok(!fs.existsSync(marker), "a repo hook ran during implant-scan's git steps");
});

test("H4: an inherited GIT_DIR cannot redirect branch deletion to a repo outside the roots", () => {
  const s = repoSetup();
  const outside = path.join(s.home, "outside", "repo");
  git(s.home, ["clone", "-q", s.origin, outside], s.env);
  git(outside, ["checkout", "-q", "-b", "precious"], s.env); git(outside, ["push", "-q", "-u", "origin", "precious"], s.env); git(outside, ["checkout", "-q", "main"], s.env);
  git(s.origin, ["branch", "-D", "precious"], s.env);
  cliRun(s.home, s.env, ["--prune-only", "--yes"], "", { GIT_DIR: path.join(outside, ".git") });
  assert.ok(git(outside, ["branch", "--format=%(refname:short)"], s.env).split("\n").includes("precious"), "branch outside roots was deleted");
});

test("M2: an unknown option stops with exit 64 before any git step", () => {
  const s = repoSetup();
  git(s.work, ["checkout", "-q", "-b", "gone2"], s.env); git(s.work, ["push", "-q", "-u", "origin", "gone2"], s.env); git(s.work, ["checkout", "-q", "main"], s.env);
  git(s.origin, ["branch", "-D", "gone2"], s.env);
  for (const bad of [["--help"], ["--scan-onyl"]]) {
    const r = cliRun(s.home, s.env, [...bad, "--yes"]);
    if (bad[0] === "--help") { assert.equal(r.code, 0); assert.match(r.out, /implant-scan install-login/); }
    else assert.equal(r.code, 64, r.out);
  }
  assert.ok(git(s.work, ["branch", "--format=%(refname:short)"], s.env).split("\n").includes("gone2"), "no branch may be deleted");
});

// ---------- agent command line ----------
test("Claude gets the prompt FIRST and multi-value flags in --flag=value form (else --add-dir swallows the prompt)", { skip: IS_WIN }, () => {
  const home = tmp("cl");
  const root = tmp("inf");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const bin = tmp("bin");
  const calls = path.join(bin, "calls.log");
  write(path.join(bin, "claude"), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "claude 9 (fake)"; exit 0; fi\nif [ "$1" = "--help" ]; then echo '  --permission-mode <mode>  (choices: "acceptEdits", "auto", "manual", "plan")'; exit 0; fi\nprintf '%s\\n' "$@" > "${calls}"\n`, 0o755);
  const PATH = [bin, path.dirname(process.execPath), "/usr/bin", "/bin"].join(path.delimiter);
  node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--roots", root, "--agent", "claude"], { env: { HOME: home, IMPLANT_SCAN_HOME: path.join(home, ".is"), PATH, IMPLANT_SCAN_ASSUME_TTY: "1" }, input: "n\n" });
  const argv = fs.readFileSync(calls, "utf8").trim().split("\n");
  assert.match(argv[0], /new finding/, "prompt must be the first argument");
  assert.ok(argv.includes("--permission-mode") && argv[argv.indexOf("--permission-mode") + 1] === "auto");
  assert.ok(argv.some((a) => a === "--disallowedTools=Bash(git push:*)"));
  assert.ok(argv.some((a) => a.startsWith("--add-dir=") && a.endsWith(path.join("app"))));
  assert.ok(!argv.includes("--add-dir"), "no space-separated --add-dir");
});

// ---------- scanner gaps ----------
test("M4: package.json with a brace in an earlier script, and a fake .gif that is JavaScript", () => {
  const r = tmp("m4");
  write(path.join(r, "p", "package.json"), JSON.stringify({ scripts: { clean: "rm -rf build/{a,b}", dev: "node " + "init && next dev" } }, null, 2));
  write(path.join(r, "p", "public", "logo.gif"), "GIF8=1;var a = function(){ return require('http') };\n");
  const { inside } = scan(r);
  assert.ok(inside.some((f) => f.category === "package-script" && f.severity === "HIGH"), JSON.stringify(inside));
  assert.ok(inside.some((f) => f.category === "fake-asset" && f.where.endsWith("logo.gif")), JSON.stringify(inside));
});
