#!/usr/bin/env node
// Create the release signing key pair.   node scripts/keygen.mjs --out /path/OUTSIDE/the/repo/implant-scan-release.key
// Writes the PRIVATE key to --out (mode 600) and the public key to src/public-key.pem.
// Do this on a clean machine; keep the private key off developer laptops and out of CI secrets; back it up offline.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { keyFingerprint } from "../src/lib.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const a = process.argv.slice(2);
const out = a[a.indexOf("--out") + 1];
if (!a.includes("--out") || !out) { console.error("usage: node scripts/keygen.mjs --out <private key path outside the repo> [--force]"); process.exit(64); }
const outAbs = path.resolve(out);
if (outAbs.startsWith(ROOT + path.sep)) { console.error("Refusing: the private key must live OUTSIDE the repository."); process.exit(1); }
const pubFile = path.join(ROOT, "src", "public-key.pem");
if ((fs.existsSync(outAbs) || fs.existsSync(pubFile)) && !a.includes("--force")) { console.error("A key already exists. Rotating keys needs a release signed with the OLD key; use --force only for a brand-new project."); process.exit(1); }
const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const pubPem = publicKey.export({ type: "spki", format: "pem" });
fs.mkdirSync(path.dirname(outAbs), { recursive: true });
fs.writeFileSync(outAbs, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
fs.writeFileSync(pubFile, pubPem);
console.log(`Private key: ${outAbs}  (keep it secret, back it up offline)`);
console.log(`Public key : ${pubFile}`);
console.log(`Fingerprint: ${keyFingerprint(pubPem)}   <- publish this in the README`);
