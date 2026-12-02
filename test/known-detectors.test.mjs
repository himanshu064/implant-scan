// known-detectors.json: a signed list of hashes of our own detector code (older scanner versions, evidence tests).
// Exact copies are hidden from the results wherever they are; a changed copy is reported again.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmp, write, M, node, ROOT, IS_WIN } from "./helpers.mjs";

const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
const homeEnv = (home) => ({ HOME: home, USERPROFILE: home, LOCALAPPDATA: path.join(home, "AppData", "Local") });

function signedInstall(knownHashes) {
  const kp = crypto.generateKeyPairSync("ed25519");
  const dir = tmp("kdproj");
  fs.cpSync(path.join(ROOT, "src"), path.join(dir, "src"), { recursive: true });
  fs.cpSync(path.join(ROOT, "scripts"), path.join(dir, "scripts"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "public-key.pem"), kp.publicKey.export({ type: "spki", format: "pem" }));
  fs.writeFileSync(path.join(dir, "src", "release.json"), JSON.stringify({ owner: "testowner", repo: "implant-scan" }));
  fs.writeFileSync(path.join(dir, "src", "known-detectors.json"), JSON.stringify({ sha256: knownHashes.map((h) => ({ sha256: h, name: "test detector" })) }));
  const key = write(path.join(tmp("kdkey"), "release.key"), kp.privateKey.export({ type: "pkcs8", format: "pem" }));
  const out = path.join(dir, "dist");
  const rel = node(path.join(dir, "scripts", "release.mjs"), ["--version", "1.0.0", "--key", key, "--out", out]);
  assert.equal(rel.code, 0, rel.out + rel.err);
  const home = tmp("kdhome");
  const ins = node(path.join(out, "v1.0.0", "install.mjs"), ["--yes", "--no-login", "--no-path"], { env: homeEnv(home) });
  assert.equal(ins.code, 0, ins.out + ins.err);
  const inst = IS_WIN ? path.join(home, "AppData", "Local", "implant-scan") : path.join(home, ".implant-scan");
  return { home, inst, relDir: path.join(out, "v1.0.0") };
}

function scanWithCli(inst, home, root) {
  const r = spawnSync(process.execPath, [path.join(inst, "cli.mjs"), "--scan-only", "--yes", "--no-update", "--roots", root], { env: { ...process.env, ...homeEnv(home) }, encoding: "utf8", timeout: 300000 });
  const dir = path.join(home, "Desktop", "implant-scan-reports");
  const reports = fs.readdirSync(dir).filter((f) => f.endsWith(".json") && !f.endsWith("-all.json")).sort();
  const report = JSON.parse(fs.readFileSync(path.join(dir, reports.at(-1)), "utf8"));
  return { code: r.status, out: (r.stdout || "") + (r.stderr || ""), inside: report.findings.filter((f) => f.where.startsWith(root)), report };
}

test("known-detectors.json is part of every signed release", () => {
  const { relDir } = signedInstall([]);
  const m = JSON.parse(fs.readFileSync(path.join(relDir, "manifest.json"), "utf8"));
  assert.ok(m.files["known-detectors.json"], "known-detectors.json must be listed (and so signed) in the manifest");
});

test("a listed detector file is hidden wherever it is; a changed copy is reported again", () => {
  const root = tmp("kdroot");
  const detector = "// an old copy of our own scanner\nconst SAMPLE = '" + M.loaderTag.replace(/'/g, '"') + "';\n";
  const a = write(path.join(root, "Desktop", "old-scanner.mjs"), detector);
  write(path.join(root, "evidence", "copy-of-old-scanner.mjs"), detector);
  const changed = write(path.join(root, "other", "old-scanner.mjs"), detector + "// changed\n");
  const { home, inst } = signedInstall([sha(a)]);
  const r = scanWithCli(inst, home, root);
  const where = r.inside.map((f) => f.where);
  assert.ok(!where.some((w) => w.includes(path.join("Desktop", "old-scanner.mjs"))), "listed detector must be hidden: " + where.join(", "));
  assert.ok(!where.some((w) => w.includes("copy-of-old-scanner.mjs")), "an exact copy anywhere must be hidden: " + where.join(", "));
  assert.ok(where.includes(changed), "a changed copy must still be reported: " + where.join(", ") + "\n" + r.out);
});

test("a known-detectors.json edited after install breaks the integrity check (no silent extra trust)", () => {
  const { home, inst } = signedInstall([]);
  fs.writeFileSync(path.join(inst, "known-detectors.json"), JSON.stringify({ sha256: ["0".repeat(64)] }));
  const r = spawnSync(process.execPath, [path.join(inst, "cli.mjs"), "--scan-only", "--yes", "--no-update", "--roots", tmp("kdempty")], { env: { ...process.env, ...homeEnv(home) }, encoding: "utf8", timeout: 120000 });
  assert.equal(r.status, 3, (r.stdout || "") + (r.stderr || ""));
});
