#!/usr/bin/env node
// Create a HARMLESS file that the scanner reports as HIGH, to try the agent hand-off by hand:
//   node scripts/make-test-finding.mjs <empty folder>
//   implant-scan --scan-only --roots <that folder>
// The "payload" is inert text built from pieces (so this script itself never matches the scanner).
import fs from "node:fs";
import path from "node:path";
const dir = process.argv[2];
if (!dir) { console.error("usage: node scripts/make-test-finding.mjs <folder>"); process.exit(64); }
const f = path.resolve(dir, "demo-app", "tailwind.config.js");
fs.mkdirSync(path.dirname(f), { recursive: true });
fs.writeFileSync(f, "module.exports = {};" + " ".repeat(199) + ["var b", "x = '-5693-9';function demo(){return 0}"].join("") + "\n");
console.log(`Created ${f}\nNow run: implant-scan --scan-only --roots "${path.resolve(dir)}"`);
