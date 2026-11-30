#!/usr/bin/env node
// Build a signed release:   node scripts/release.mjs --version 1.0.0 --key /path/to/implant-scan-release.key [--out dist]
// Produces dist/v<version>/ (each file + manifest.json + manifest.json.sig + SHA256SUMS) and dist/implant-scan-v<version>.zip,
// then prints the `gh release create` command. It never uploads anything itself.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { RELEASE_FILES, sha256File, signBuffer, verifyFolder, keyFingerprint, readJson, runProg, which } from "../src/lib.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const a = process.argv.slice(2);
const val = (k) => (a.includes(k) ? a[a.indexOf(k) + 1] : undefined);
const version = val("--version");
const keyFile = val("--key");
const outRoot = path.resolve(val("--out") || path.join(ROOT, "dist"));
if (!version || !/^\d+\.\d+\.\d+$/.test(version) || !keyFile) { console.error("usage: node scripts/release.mjs --version 1.2.3 --key <private key> [--out dist]"); process.exit(64); }

const src = path.join(ROOT, "src");
const pubPem = fs.readFileSync(path.join(src, "public-key.pem"), "utf8");
const privPem = fs.readFileSync(keyFile, "utf8");
const derived = crypto.createPublicKey(crypto.createPrivateKey(privPem)).export({ type: "spki", format: "pem" });
if (derived.trim() !== pubPem.trim()) { console.error("The private key does not match src/public-key.pem. Refusing to sign."); process.exit(1); }
const rel = readJson(path.join(src, "release.json"), {});
if (!rel.owner && !a.includes("--allow-no-owner")) { console.error("src/release.json has no owner: installed copies would never update. Set it, or pass --allow-no-owner."); process.exit(1); }

const dir = path.join(outRoot, `v${version}`);
fs.rmSync(dir, { recursive: true, force: true });
fs.mkdirSync(dir, { recursive: true });
const files = {};
for (const f of RELEASE_FILES) {
  fs.copyFileSync(path.join(src, f), path.join(dir, f));
  files[f] = sha256File(path.join(dir, f));
}
const manifest = { name: "implant-scan", version, created: new Date().toISOString(), files };
const raw = Buffer.from(JSON.stringify(manifest, null, 2) + "\n");
fs.writeFileSync(path.join(dir, "manifest.json"), raw);
fs.writeFileSync(path.join(dir, "manifest.json.sig"), signBuffer(raw, privPem) + "\n");
const check = verifyFolder(dir, pubPem);
if (!check.ok) { console.error("Self-check failed:", check.problems); process.exit(1); }
const all = [...RELEASE_FILES, "manifest.json", "manifest.json.sig"];
fs.writeFileSync(path.join(dir, "SHA256SUMS"), all.map((f) => `${sha256File(path.join(dir, f))}  ${f}`).join("\n") + "\n");

// zip for people installing by hand: implant-scan-v<version>/...
const zipName = `implant-scan-v${version}.zip`;
const zipPath = path.join(outRoot, zipName);
const stage = path.join(outRoot, `implant-scan-v${version}`);
fs.rmSync(stage, { recursive: true, force: true });
fs.cpSync(dir, stage, { recursive: true });
fs.rmSync(zipPath, { force: true });
const zr = which("zip") ? runProg("zip", ["-qr", zipName, path.basename(stage)], { cwd: outRoot }) : runProg("tar", ["-a", "-c", "-f", zipName, path.basename(stage)], { cwd: outRoot });
fs.rmSync(stage, { recursive: true, force: true });
if (zr.code !== 0) console.warn("Could not build the zip:", zr.stderr);
else fs.appendFileSync(path.join(dir, "SHA256SUMS"), `${sha256File(zipPath)}  ${zipName}\n`);

console.log(`Signed release ${version} in ${dir}`);
console.log(`Key fingerprint: ${keyFingerprint(pubPem)}`);
console.log(`\nPublish (after review):\n  gh release create v${version} --repo ${rel.owner || "<owner>"}/${rel.repo || "implant-scan"} --title "implant-scan ${version}" \\\n    ${all.map((f) => path.relative(process.cwd(), path.join(dir, f))).join(" ")} \\\n    ${path.relative(process.cwd(), path.join(dir, "SHA256SUMS"))} ${path.relative(process.cwd(), zipPath)}`);
