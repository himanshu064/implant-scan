// Shared helpers for cli.mjs and install.mjs. No dependencies; macOS, Windows and Linux.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const IS_WIN = process.platform === "win32";
export const IS_MAC = process.platform === "darwin";
export const HERE = path.dirname(fileURLToPath(import.meta.url));

/** Files that make up a release, all flat in one folder. */
export const RELEASE_FILES = ["implant-scan.mjs", "cli.mjs", "lib.mjs", "install.mjs", "patterns.txt", "agent-rules.md", "clean.mjs", "uninstall.mjs", "release.json", "public-key.pem", "known-detectors.json"];

/** Install folder: ~/.implant-scan (Windows: %LOCALAPPDATA%\implant-scan). IMPLANT_SCAN_HOME overrides (tests). */
export function homeDir() {
  if (process.env.IMPLANT_SCAN_HOME) return path.resolve(process.env.IMPLANT_SCAN_HOME);
  if (IS_WIN) return path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "implant-scan");
  return path.join(os.homedir(), ".implant-scan");
}
export const p = (...a) => path.join(homeDir(), ...a);

/** The Desktop folder from `reg query "…\User Shell Folders" /v Desktop` output, with %VARS% expanded; null if unknown. */
export function desktopFromRegistry(out, env = process.env) {
  const m = String(out).match(/^\s*Desktop\s+REG_(?:EXPAND_)?SZ\s+(.+?)\s*$/m);
  if (!m) return null;
  const vars = Object.fromEntries(Object.entries(env).map(([k, v]) => [k.toUpperCase(), v]));
  let bad = false;
  const val = m[1].replace(/%([^%]+)%/g, (_, k) => { const v = vars[k.toUpperCase()]; if (v == null) bad = true; return v ?? ""; });
  return bad ? null : val;
}
const isDir = (d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } };
/**
 * Full reports: Desktop/implant-scan-reports. Windows can move the Desktop (OneDrive, OneDrive for work): the real
 * place is read from the registry, used when it exists inside the user folder (so a test's fake home never writes to
 * the real Desktop). Otherwise OneDrive\Desktop when it exists, else Desktop.
 */
export function reportsDir() {
  const home = os.homedir();
  let desk = null;
  if (IS_WIN) {
    const r = spawnSync("reg", ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", "/v", "Desktop"], { encoding: "utf8", timeout: 10000, windowsHide: true });
    const d = desktopFromRegistry(r.stdout || "");
    const rel = d ? path.relative(home.toLowerCase(), d.toLowerCase()) : "..";
    if (d && !rel.startsWith("..") && !path.isAbsolute(rel) && isDir(d)) desk = d;
  }
  desk ||= [path.join(home, "OneDrive", "Desktop"), path.join(home, "Desktop")].find(isDir) || path.join(home, "Desktop");
  return path.join(desk, "implant-scan-reports");
}

/** SHA-256 hashes from a release folder's known-detectors.json (our own detector code). Bad or missing file: none. */
export function knownDetectorHashes(dir) {
  const list = readJson(path.join(dir, "known-detectors.json"), null)?.sha256;
  if (!Array.isArray(list)) return [];
  return list.map((e) => (typeof e === "string" ? e : e?.sha256)).filter((h) => typeof h === "string" && /^[0-9a-f]{64}$/.test(h));
}

export function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return fallback; }
}
export function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(data, null, 2) + "\n");
}
/**
 * mkdir -p that remembers, in cfg.createdDirs, each folder it really created (so uninstall can remove it again when
 * it is empty). Folders that already existed are never recorded.
 */
export function mkdirTracked(dir, cfg) {
  const made = [];
  for (let d = path.resolve(dir); !fs.existsSync(d); d = path.dirname(d)) { made.push(d); if (path.dirname(d) === d) break; }
  fs.mkdirSync(dir, { recursive: true });
  cfg.createdDirs = [...new Set([...(cfg.createdDirs || []), ...made])];
  return dir;
}
export const loadConfig = () => readJson(p("config.json"), {});
export const saveConfig = (c) => writeJson(p("config.json"), c);

export const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
export const sha256File = (f) => sha256(fs.readFileSync(f));

// ---------- Signing (Ed25519, Node built-in) ----------
export function keyFingerprint(pem) {
  const der = crypto.createPublicKey(pem).export({ type: "spki", format: "der" });
  return "SHA256:" + crypto.createHash("sha256").update(der).digest("base64").replace(/=+$/, "");
}
export function signBuffer(buf, privatePem) {
  return crypto.sign(null, buf, crypto.createPrivateKey(privatePem)).toString("base64");
}
export function verifyBuffer(buf, sigB64, publicPem) {
  try { return crypto.verify(null, buf, crypto.createPublicKey(publicPem), Buffer.from(String(sigB64).trim(), "base64")); } catch { return false; }
}

/** Release file names: plain names only (no folders, no "..", no leading dot). */
export const SAFE_NAME = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;

/**
 * Check a folder holding manifest.json + manifest.json.sig against a public key.
 * Returns { ok, manifest, problems[] }. Every file listed must exist with the listed SHA-256.
 */
export function verifyFolder(dir, publicPem) {
  const problems = [];
  let raw, sig, manifest;
  try { raw = fs.readFileSync(path.join(dir, "manifest.json")); } catch { return { ok: false, problems: ["manifest.json missing"] }; }
  try { sig = fs.readFileSync(path.join(dir, "manifest.json.sig"), "utf8"); } catch { return { ok: false, problems: ["manifest.json.sig missing"] }; }
  if (!publicPem) return { ok: false, problems: ["no public key to check the signature with"] };
  if (!verifyBuffer(raw, sig, publicPem)) return { ok: false, problems: ["signature does NOT match the release key"] };
  try { manifest = JSON.parse(raw.toString("utf8")); } catch { return { ok: false, problems: ["manifest.json is not valid JSON"] }; }
  if (!manifest || typeof manifest.files !== "object" || Array.isArray(manifest.files)) return { ok: false, problems: ["manifest has no file list"] };
  for (const [name, hash] of Object.entries(manifest.files)) {
    if (!SAFE_NAME.test(name)) { problems.push(`bad file name in manifest: ${name}`); continue; }
    const f = path.join(dir, name);
    if (!fs.existsSync(f)) problems.push(`${name} missing`);
    else if (sha256File(f) !== hash) problems.push(`${name} changed (SHA-256 does not match the signed manifest)`);
  }
  return { ok: problems.length === 0, manifest, problems };
}

/** Compare "1.2.3" style versions (leading "v" ignored). Returns -1, 0, 1. */
export function cmpVersion(a, b) {
  const pa = String(a).replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = String(b).replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length, 3); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d > 0 ? 1 : -1;
  }
  return 0;
}

// ---------- Processes ----------
/** Find a program on PATH (Windows: also .exe/.cmd/.bat). Returns absolute path or null. */
export function which(name) {
  // Windows: only real programs (.exe/.cmd/...). npm puts an extensionless POSIX sh shim next to claude.cmd,
  // which Windows cannot run, so the bare name is tried only when it already has an extension.
  const exts = IS_WIN ? (process.env.PATHEXT || ".EXE;.CMD;.BAT").split(";").filter(Boolean) : [""];
  const tries = IS_WIN ? (path.extname(name) ? [""] : exts) : exts;
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    if (!dir) continue;
    for (const e of tries) {
      const f = path.join(dir, name + e.toLowerCase());
      const g = path.join(dir, name + e);
      for (const c of new Set([f, g])) {
        try { if (fs.statSync(c).isFile()) { if (!IS_WIN) fs.accessSync(c, fs.constants.X_OK); return c; } } catch {}
      }
    }
  }
  return null;
}

/** Quote one argument for cmd.exe /s /c "..." (Windows .cmd / .bat shims). */
export function quoteWinArg(a) {
  const s = String(a);
  if (s && !/[\s"&|<>^%()!]/.test(s)) return s;
  return '"' + s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1").replace(/%/g, '"^%"') + '"';
}

/**
 * Run a program. Handles Windows .cmd/.bat shims (Node refuses to spawn them directly) by going through cmd.exe.
 * opts: { cwd, env, timeout, inherit (stdio inherit), input }
 */
export function runProg(file, args = [], opts = {}) {
  const stdio = opts.inherit ? "inherit" : ["pipe", "pipe", "pipe"];
  const base = { cwd: opts.cwd, env: opts.env || process.env, timeout: opts.timeout, encoding: "utf8", stdio, input: opts.input, maxBuffer: 64 << 20, windowsHide: !opts.inherit };
  let r;
  if (IS_WIN && /\.(cmd|bat)$/i.test(file)) {
    const line = [quoteWinArg(file), ...args.map(quoteWinArg)].join(" ");
    r = spawnSync(process.env.ComSpec || "cmd.exe", ["/d", "/s", "/c", `"${line}"`], { ...base, windowsVerbatimArguments: true });
  } else {
    r = spawnSync(file, args, base);
  }
  return { code: r.status === null ? (r.error ? -1 : 128) : r.status, stdout: r.stdout || "", stderr: r.stderr || "", error: r.error, timedOut: r.error && r.error.code === "ETIMEDOUT" };
}

// ---------- Output ----------
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (n) => (s) => (useColor ? `\x1b[${n}m${s}\x1b[0m` : String(s));
export const red = c(31), green = c(32), yellow = c(33), dim = c(2), bold = c(1);
export const say = (...m) => console.log(...m);

let pipedLines = null;
/** One key press: returns the key ("\r" for Enter). Non-TTY: reads a line (empty line = Enter). */
/** Wait for one key. With timeoutMs, give up after that long and return null (only in a terminal: piped input never waits). */
export function askKey(question, { timeoutMs } = {}) {
  process.stdout.write(question);
  if (!process.stdin.isTTY) {
    if (pipedLines === null) { // read all piped input once, then hand out one line per question
      const chunks = [];
      const buf = Buffer.alloc(65536);
      for (;;) { let n = 0; try { n = fs.readSync(0, buf, 0, buf.length, null); } catch { n = 0; } if (!n) break; chunks.push(Buffer.from(buf.subarray(0, n))); }
      pipedLines = Buffer.concat(chunks).toString("utf8").split(/\r?\n/);
    }
    const line = pipedLines.length ? pipedLines.shift() : "";
    process.stdout.write("\n");
    return line === "" ? "\r" : line[0];
  }
  return new Promise((resolve) => {
    const stop = () => { process.stdin.setRawMode(false); process.stdin.pause(); process.stdout.write("\n"); };
    const onData = (d) => {
      clearTimeout(timer);
      stop();
      const k = d.toString("utf8");
      if (k === "\u0003") process.exit(130); // Ctrl+C
      resolve(k[0] === "\n" ? "\r" : k[0]);
    };
    const timer = timeoutMs ? setTimeout(() => { process.stdin.removeListener("data", onData); stop(); resolve(null); }, timeoutMs) : null;
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.once("data", onData);
  });
}

/** Append a line to today's log in <home>/logs. */
export function logLine(text) {
  const d = new Date();
  const f = p("logs", `${d.toISOString().slice(0, 10)}.log`);
  try { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.appendFileSync(f, `${d.toISOString()} ${text}\n`); } catch {}
}

// ---------- "all-drives": every local drive, found again at each run ----------
/** The word that set-roots / --roots accept for "every local drive". */
export const ALL_DRIVES = "all-drives";
export const isAllDrives = (r) => String(r).trim().toLowerCase() === ALL_DRIVES;

/** Output of the DriveInfo one-liner ("C:\|Fixed|True" per line) -> fixed and USB drives that are ready. */
export function parseWinDrives(out) {
  return String(out).split(/\r?\n/).map((l) => l.trim().split("|"))
    .filter(([root, type, ready]) => /^[A-Za-z]:\\$/.test(root || "") && /^(Fixed|Removable)$/.test(type || "") && ready === "True")
    .map(([root]) => root.toUpperCase());
}
/** Output of macOS `mount` -> local, writable volumes directly in /Volumes (no network shares, disk images, Time Machine). */
export function parseMacMounts(out) {
  const res = [];
  for (const l of String(out).split("\n")) {
    const m = l.match(/^.+? on (\/Volumes\/[^/]+) \(([^)]*)\)\s*$/);
    if (!m || path.posix.basename(m[1]).startsWith(".")) continue;
    const flags = m[2].split(",").map((s) => s.trim());
    if (flags.includes("local") && !flags.includes("read-only")) res.push(m[1]);
  }
  return res;
}
/** /proc/mounts -> local, writable disks under /media, /mnt and /run/media. */
export function parseLinuxMounts(out) {
  const NET = /^(nfs4?|cifs|smb3|smbfs|fuse\.sshfs|sshfs|9p|drvfs|davfs|fuse\.rclone)$/;
  const res = [];
  for (const l of String(out).split("\n")) {
    const [, mnt, type, opts] = l.trim().split(/\s+/);
    if (!mnt || !/^\/(media|mnt|run\/media)\//.test(mnt) || NET.test(type) || String(opts).split(",").includes("ro")) continue;
    res.push(mnt.replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8))));
  }
  return res;
}

/** Local drives on this machine, found now (a USB disk plugged in since last time is included). */
export function listDrives() {
  if (process.env.IMPLANT_SCAN_TEST_DRIVES) return JSON.parse(process.env.IMPLANT_SCAN_TEST_DRIVES); // tests only
  if (IS_WIN) {
    const ps = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const r = runProg(ps, ["-NoProfile", "-NonInteractive", "-Command", "[IO.DriveInfo]::GetDrives() | % { '{0}|{1}|{2}' -f $_.Name,$_.DriveType,$_.IsReady }"], { timeout: 30000 });
    const d = parseWinDrives(r.stdout);
    if (d.length) return d;
    // PowerShell missing or blocked: every drive letter that answers (may include network drives)
    return "CDEFGHIJKLMNOPQRSTUVWXYZ".split("").map((l) => `${l}:\\`).filter((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } });
  }
  if (IS_MAC) return parseMacMounts(runProg("/sbin/mount", [], { timeout: 30000 }).stdout);
  try { return parseLinuxMounts(fs.readFileSync("/proc/mounts", "utf8")); } catch { return []; }
}

// Folders at the top of a drive that hold the operating system, installed programs or deleted files (compared in lower case)
const DRIVE_SKIP = new Set(["windows", "windows.old", "program files", "program files (x86)", "programdata", "$recycle.bin",
  "system volume information", "recovery", "perflogs", "$windows.~bt", "$windows.~ws", "$winreagent", "$sysreset", "$getcurrent",
  "config.msi", "msocache", "onedrivetemp", "esd", "backups.backupdb", "lost+found"]);
const LOOSE_EXT = new Set([".js", ".mjs", ".cjs", ".ts", ".json", ".bat", ".cmd", ".ps1", ".sh", ".vbs"]);
const inside = (child, parent) => { const r = path.relative(parent, child); return !r.startsWith("..") && !path.isAbsolute(r); };

/**
 * Folders to scan for "all-drives": the home folder, plus every top-level folder of every drive except system ones,
 * hidden ones and the one holding the home folder (e.g. C:\Users). A drive that is itself a git repo is scanned whole.
 */
export function driveRoots({ drives, home }) {
  const out = [path.resolve(home)];
  for (const d of drives) {
    if (fs.existsSync(path.join(d, ".git"))) { out.push(path.resolve(d)); continue; }
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      // loose scripts at the top of a drive (e.g. D:\d.js) are checked as single files
      if (e.isFile() && LOOSE_EXT.has(path.extname(e.name).toLowerCase())) { out.push(path.resolve(d, e.name)); continue; }
      if (!e.isDirectory() || e.isSymbolicLink() || e.name.startsWith(".") || DRIVE_SKIP.has(e.name.toLowerCase())) continue;
      const full = path.resolve(d, e.name);
      if (inside(path.resolve(home), full)) continue;
      out.push(full);
    }
  }
  return out;
}

/** Turn a saved roots list into folders: "all-drives" becomes driveRoots(); a folder inside another root is dropped. */
export function expandRoots(list, { drives = [], home = os.homedir() } = {}) {
  const all = [];
  for (const r of list) all.push(...(isAllDrives(r) ? driveRoots({ drives, home }) : [path.resolve(r)]));
  return all.filter((r, i) => !all.some((o, j) => j !== i && inside(r, o) && (path.relative(o, r) !== "" || j < i)));
}
