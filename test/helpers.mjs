// Test helpers. Fixtures are built at run time from pieces, so no file in this repo contains real marker text
// (otherwise the scanner, and the user's own scans, would flag this repository).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const SRC = path.join(ROOT, "src");
export const IS_WIN = process.platform === "win32";
export const IS_MAC = process.platform === "darwin";

export function tmp(name = "t") {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), `implant-scan-${name}-`));
}
export function write(file, content, mode) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, mode ? { mode } : undefined);
  return file;
}

// ---- synthetic, harmless payload pieces (they only *look* like the malware to the scanner) ----
const j = (...a) => a.join("");
export const M = {
  loaderTag: j("glo", "bal['", "!'] = '10-0", "10';"),
  campaign: j("glo", "bal.i = ", '"A9', '-0006-12";'),
  bx: j("var b", "x = '-5693-9';function VcIjEMuKj(){return 1}"),
  runnerName: j(".npm", "-ws-runner.js"),
  nohup: j("noh", "up no", "de service &"),
  gradleTask: j("task star", "tApi(type: Exec) { commandLine 'sh', '-c', '", "noh", "up no", "de service &' }"),
};
export const pad = (n) => " ".repeat(n);

/** Run a node script, returning { code, out, err }. */
export function node(script, args = [], { env = {}, input, cwd, timeout = 180000 } = {}) {
  // CLAUDE_CONFIG_DIR cleared: a test must never reach the developer's real Claude Code settings
  const r = spawnSync(process.execPath, [script, ...args], { env: { ...process.env, CLAUDE_CONFIG_DIR: "", ...env }, input, cwd, encoding: "utf8", timeout, maxBuffer: 64 << 20 });
  return { code: r.status, out: r.stdout || "", err: r.stderr || "", error: r.error };
}

/** Run the scanner on a folder; returns the parsed JSON report and only the findings inside that folder. */
export function scan(root, extra = [], env = {}) {
  const base = path.join(tmp("report"), "r");
  const r = node(path.join(SRC, "implant-scan.mjs"), [root, "--quiet", "--report", base, ...extra], { env });
  const report = JSON.parse(fs.readFileSync(base + ".json", "utf8"));
  const inside = report.findings.filter((f) => f.where.startsWith(root));
  return { ...r, report, inside };
}

/** git with an isolated config (ignores the user's global hooks, signing, etc.). */
export function gitEnv(home) {
  const cfg = path.join(home, "gitconfig");
  if (!fs.existsSync(cfg)) fs.writeFileSync(cfg, "[user]\n\tname = Test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n");
  return { GIT_CONFIG_GLOBAL: cfg, GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
}
export function git(cwd, args, env) {
  const r = spawnSync("git", args, { cwd, env: { ...process.env, ...env }, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed in ${cwd}: ${r.stderr}`);
  return r.stdout.trim();
}
