import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { tmp, write, node, ROOT } from "./helpers.mjs";

/** A throwaway copy of the project with its own signing key and release owner "testowner". */
function project(keyPair = crypto.generateKeyPairSync("ed25519")) {
  const dir = tmp("proj");
  fs.cpSync(path.join(ROOT, "src"), path.join(dir, "src"), { recursive: true });
  fs.cpSync(path.join(ROOT, "scripts"), path.join(dir, "scripts"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "public-key.pem"), keyPair.publicKey.export({ type: "spki", format: "pem" }));
  fs.writeFileSync(path.join(dir, "src", "release.json"), JSON.stringify({ owner: "testowner", repo: "implant-scan" }));
  const key = write(path.join(tmp("key"), "release.key"), keyPair.privateKey.export({ type: "pkcs8", format: "pem" }));
  return { dir, key, keyPair };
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
  return process.platform === "win32" ? path.join(home, "AppData", "Local", "implant-scan") : path.join(home, ".implant-scan");
}
/** Async run (the fake GitHub server lives in this process, so spawnSync would deadlock). */
function runCli(installDir, home, args, env = {}) {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [path.join(installDir, "cli.mjs"), ...args], { env: { ...process.env, HOME: home, USERPROFILE: home, LOCALAPPDATA: path.join(home, "AppData", "Local"), ...env } });
    let out = ""; c.stdout.on("data", (d) => (out += d)); c.stderr.on("data", (d) => (out += d));
    c.on("close", (code) => resolve({ code, out }));
  });
}
/** Local stand-in for api.github.com + release downloads, serving the files of one release folder. */
async function fakeGitHub(relDir, tag) {
  const srv = http.createServer((req, res) => {
    const base = `http://127.0.0.1:${srv.address().port}`;
    if (req.url === "/repos/testowner/implant-scan/releases/latest") {
      const assets = fs.readdirSync(relDir).map((n) => ({ name: n, browser_download_url: `${base}/dl/${n}` }));
      res.setHeader("content-type", "application/json");
      return res.end(JSON.stringify({ tag_name: `v${tag}`, assets }));
    }
    if (req.url.startsWith("/dl/")) { const f = path.join(relDir, path.basename(req.url)); if (fs.existsSync(f)) return res.end(fs.readFileSync(f)); }
    res.statusCode = 404; res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { srv, base: `http://127.0.0.1:${srv.address().port}` };
}

test("signed release builds, installs, and reports its version and key", async () => {
  const proj = project();
  const rel = release(proj, "1.0.0");
  for (const f of ["manifest.json", "manifest.json.sig", "SHA256SUMS", "cli.mjs", "implant-scan.mjs", "public-key.pem"]) assert.ok(fs.existsSync(path.join(rel, f)), f);
  assert.ok(fs.existsSync(path.join(proj.dir, "dist", "implant-scan-v1.0.0.zip")), "zip for manual installs");
  const home = tmp("home");
  const inst = install(rel, home);
  const v = await runCli(inst, home, ["version"]);
  assert.match(v.out, /implant-scan 1\.0\.0\n/);
  assert.match(v.out, /release key  : SHA256:/);
  const cfg = JSON.parse(fs.readFileSync(path.join(inst, "config.json"), "utf8"));
  assert.equal(cfg.nodePath, process.execPath, "absolute node path recorded for the log-in item");
});

/** The REAL user Path from HKCU\Environment (a fake HOME/LOCALAPPDATA does not redirect the registry). */
function realUserPath() {
  const ps = "[string][Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment').GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)";
  const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
}
test("test installs into a fake home never change the real user PATH (Windows registry)", { skip: process.platform !== "win32" }, () => {
  const before = realUserPath();
  install(release(project(), "1.0.0"), tmp("home"));
  assert.equal(realUserPath(), before, "install.mjs wrote a temp test folder into the real HKCU\\Environment Path");
});

test("a download whose files do not match the signature is refused by the installer", () => {
  const proj = project();
  const rel = release(proj, "1.0.0");
  fs.appendFileSync(path.join(rel, "implant-scan.mjs"), "\n// tampered\n");
  const home = tmp("home");
  const r = node(path.join(rel, "install.mjs"), ["--yes", "--no-login", "--no-path"], { env: { HOME: home, USERPROFILE: home } });
  assert.equal(r.code, 1);
  assert.match(r.err, /does NOT match its signature: implant-scan\.mjs changed/);
});

test("a tampered installed copy refuses to run (exit 3) and scans nothing", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  fs.appendFileSync(path.join(inst, "implant-scan.mjs"), "\n// tampered\n");
  const r = await runCli(inst, home, ["--scan-only", "--yes", "--no-update", "--roots", tmp("empty")]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /does not match its signed release/);
});

test("update: a newer release signed with the installed key is installed; the old one is kept for rollback", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  const rel2 = release(proj, "1.1.0");
  const gh = await fakeGitHub(rel2, "1.1.0");
  try {
    const r = await runCli(inst, home, ["--scan-only", "--yes", "--roots", tmp("empty")], { IMPLANT_SCAN_API_BASE: gh.base });
    assert.match(r.out, /Updated 1\.0\.0 -> 1\.1\.0 \(signature checked\)/, r.out);
    assert.equal(JSON.parse(fs.readFileSync(path.join(inst, "manifest.json"), "utf8")).version, "1.1.0");
    assert.equal(JSON.parse(fs.readFileSync(path.join(inst, "previous", "manifest.json"), "utf8")).version, "1.0.0");
  } finally { gh.srv.close(); }
});

test("update: a release signed with a DIFFERENT key is refused; the installed copy is unchanged", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.0.0"), home);
  const evil = project(); // same code, attacker's key
  const rel2 = release(evil, "1.1.0");
  const gh = await fakeGitHub(rel2, "1.1.0");
  try {
    const r = await runCli(inst, home, ["--scan-only", "--yes", "--roots", tmp("empty")], { IMPLANT_SCAN_API_BASE: gh.base });
    assert.match(r.out, /Update refused: signature does NOT match the release key/, r.out);
    assert.equal(JSON.parse(fs.readFileSync(path.join(inst, "manifest.json"), "utf8")).version, "1.0.0");
  } finally { gh.srv.close(); }
});

test("update: a release whose tag claims a newer version but whose signed manifest is older is refused", async () => {
  const proj = project();
  const home = tmp("home");
  const inst = install(release(proj, "1.2.0"), home);
  const old = release(proj, "1.0.0"); // genuinely signed, but old
  const gh = await fakeGitHub(old, "9.9.9");
  try {
    const r = await runCli(inst, home, ["--scan-only", "--yes", "--roots", tmp("empty")], { IMPLANT_SCAN_API_BASE: gh.base });
    assert.match(r.out, /Update refused: manifest says 1\.0\.0, release tag says 9\.9\.9/, r.out);
    assert.equal(JSON.parse(fs.readFileSync(path.join(inst, "manifest.json"), "utf8")).version, "1.2.0");
  } finally { gh.srv.close(); }
});
