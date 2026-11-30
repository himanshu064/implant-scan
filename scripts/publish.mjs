#!/usr/bin/env node
// Publish a signed release from main, in one step, on the signing machine (the key never goes to GitHub):
//
//   npm run publish-release -- --key /path/to/implant-scan-release.key            next patch version (1.0.1 -> 1.0.2)
//   npm run publish-release -- --key <key> --minor | --major | --version 1.2.3
//   npm run publish-release -- --key <key> --dry-run                              build and check only: no tag, no upload
//   IMPLANT_SCAN_RELEASE_KEY=/path/to/key npm run publish-release                 key path from the environment
//
// It refuses unless: you are on main, nothing tracked is uncommitted, main is pushed (HEAD = origin/main), no repo
// file contains marker text, `npm test` passes here, and src/ changed since the last release. Then it builds and
// signs dist/v<version>/ with scripts/release.mjs, pushes the tag v<version> and creates the GitHub Release with
// every release file, SHA256SUMS and the zip.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readJson, runProg, which, keyFingerprint } from "../src/lib.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const a = process.argv.slice(2);
const val = (k) => (a.includes(k) ? a[a.indexOf(k) + 1] : undefined);
const has = (k) => a.includes(k);
const DRY = has("--dry-run");

const fail = (msg) => { console.error(`\npublish: ${msg}`); process.exit(1); };
const run = (cmd, args, opts = {}) => {
  const r = runProg(cmd, args, { cwd: ROOT, timeout: 10 * 60000, ...opts });
  if (r.code !== 0 && !opts.allowFail) fail(`${cmd} ${args.join(" ")} failed:\n${(r.stderr || r.stdout).trim()}`);
  return r;
};
const git = (...args) => run("git", args).stdout.trim();
const step = (msg) => console.log(`- ${msg}`);

// ---------- key ----------
const keyFile = val("--key") || process.env.IMPLANT_SCAN_RELEASE_KEY;
if (!keyFile) fail("no signing key: pass --key <file> or set IMPLANT_SCAN_RELEASE_KEY.");
const keyPath = path.resolve(keyFile);
if (!fs.existsSync(keyPath)) fail(`key file not found: ${keyPath}`);
if (!path.relative(ROOT, keyPath).startsWith("..")) fail("the signing key is inside the repository folder. Keep it outside, so it can never be committed.");
if (!which("gh")) fail("the GitHub CLI (gh) is not installed.");

// ---------- repo state ----------
const rel = readJson(path.join(ROOT, "src", "release.json"), {});
if (!rel.owner) fail("src/release.json has no owner.");
const repo = `${rel.owner}/${rel.repo || "implant-scan"}`;

console.log(`Publishing ${repo}${DRY ? " (dry run)" : ""}`);
if (git("rev-parse", "--abbrev-ref", "HEAD") !== "main") fail("not on main. Switch to main first.");
if (git("status", "--porcelain", "--untracked-files=no")) fail("there are uncommitted changes to tracked files. Commit or stash them first.");
run("git", ["fetch", "--quiet", "--tags", "origin", "main"]);
const head = git("rev-parse", "HEAD");
if (head !== git("rev-parse", "origin/main")) fail("HEAD is not origin/main. Push (or pull) first, so the release is exactly what is on GitHub.");
step(`main is pushed: ${head.slice(0, 7)}`);

// ---------- checks: no marker text, npm test ----------
const patterns = path.join(ROOT, "src", "patterns.txt");
const scanned = ["src", "test", "scripts"].flatMap((d) => fs.readdirSync(path.join(ROOT, d)).map((f) => path.join(ROOT, d, f))).concat(path.join(ROOT, "README.md")).filter((f) => fs.statSync(f).isFile());
const marker = run("grep", ["-HnE", "-f", patterns, ...scanned], { allowFail: true });
if (marker.code === 0) fail(`marker text found in repo files (build it from pieces, see CLAUDE.md):\n${marker.stdout.trim()}`);
if (marker.code !== 1) fail(`the marker check could not run:\n${marker.stderr.trim()}`);
step("no marker text in repo files");
console.log("- npm test (a few minutes) ...");
const npm = which("npm");
if (!npm) fail("npm is not installed.");
const t = run(npm, ["test"], { allowFail: true, timeout: 30 * 60000 });
const summary = (t.stdout + t.stderr).split("\n").filter((l) => /^ℹ (tests|pass|fail|skipped) /.test(l)).join(", ");
if (t.code !== 0) fail(`npm test failed (${summary}). Run \`npm test\` to see which test.`);
step(`npm test passed (${summary})`);

// ---------- version ----------
const tags = git("tag", "--list", "v*", "--sort=-v:refname").split("\n").filter((t) => /^v\d+\.\d+\.\d+$/.test(t));
const prevTag = tags[0] || null;
const prev = (prevTag || "v0.0.0").slice(1).split(".").map(Number);
let version = val("--version");
if (version && !/^\d+\.\d+\.\d+$/.test(version)) fail(`--version must look like 1.2.3, got ${version}`);
if (!version) {
  const [M, m, p] = prev;
  version = has("--major") ? `${M + 1}.0.0` : has("--minor") ? `${M}.${m + 1}.0` : `${M}.${m}.${p + 1}`;
}
const newer = (x, y) => { for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
if (prevTag && !newer(version.split(".").map(Number), prev)) fail(`version ${version} is not newer than ${prevTag}.`);
if (tags.includes(`v${version}`)) fail(`tag v${version} already exists.`);
if (prevTag) {
  const changed = git("diff", "--name-only", prevTag, "HEAD", "--", "src");
  if (!changed && !has("--force")) fail(`nothing in src/ changed since ${prevTag}: nothing to release (pass --force to release anyway).`);
}
step(`version ${version}${prevTag ? ` (previous ${prevTag})` : ""}`);

// ---------- build + sign ----------
const out = path.join(ROOT, "dist");
const r = run(process.execPath, [path.join(ROOT, "scripts", "release.mjs"), "--version", version, "--key", keyPath, "--out", out]);
const dir = path.join(out, `v${version}`);
const zip = path.join(out, `implant-scan-v${version}.zip`);
if (!fs.existsSync(path.join(dir, "manifest.json.sig"))) fail(`release.mjs did not produce a signed release:\n${r.stdout}${r.stderr}`);
if (!fs.existsSync(zip)) fail("release.mjs did not produce the zip.");
const assets = [...fs.readdirSync(dir).map((f) => path.join(dir, f)), zip];
step(`signed: ${path.relative(ROOT, dir)} (${assets.length} files to upload)`);

// ---------- notes ----------
const fp = keyFingerprint(fs.readFileSync(path.join(ROOT, "src", "public-key.pem"), "utf8"));
const log = git("log", "--format=- %s", "--no-merges", prevTag ? `${prevTag}..HEAD` : "HEAD");
const notes = `${log || "- (no commit messages)"}\n\nRelease key fingerprint: ${fp}\n`;
const notesFile = path.join(out, `notes-v${version}.md`);
fs.writeFileSync(notesFile, notes);

if (DRY) {
  console.log(`\nDry run: nothing tagged or uploaded. Notes:\n\n${notes}`);
  process.exit(0);
}

// ---------- tag + release ----------
run("git", ["tag", "-a", `v${version}`, "-m", `implant-scan ${version}`, head]);
run("git", ["push", "origin", `refs/tags/v${version}`]);
step(`tag v${version} pushed`);
run("gh", ["release", "create", `v${version}`, "--repo", repo, "--verify-tag", "--title", `implant-scan ${version}`, "--notes-file", notesFile, ...assets]);
step(`release created: https://github.com/${repo}/releases/tag/v${version}`);
console.log(`\nDone. Installed copies update to ${version} at their next run.`);
