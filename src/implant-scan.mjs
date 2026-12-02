#!/usr/bin/env node
/**
 * implant-scan.mjs - READ-ONLY scanner for the Node.js implant / repo-poisoning family seen in Nov 2026
 * (VS Code folderOpen task -> fake font file -> hidden runner in ~/.node_modules -> attacker server, clipboard stealer;
 *  loaders hidden after long runs of spaces in config files; `node init` npm hooks; Gradle / nohup launchers).
 *
 * macOS, Windows and Linux. No dependencies. Never kills, deletes or edits anything.
 *
 *   node implant-scan.mjs [folders...]          scan these folders for infected repos (default: your home folder)
 *   --deep                                      also look inside node_modules (slower)
 *   --report <base>                             write <base>.txt and <base>.json (default: Desktop/implant-scan-reports/implant-scan-report-<host>-<time>)
 *   --allowlist <file.json>                     ignore findings on files whose SHA-256 is listed ({"sha256": [...]} or [{ "sha256": ... }])
 *   --quiet                                     no progress lines on stderr
 *   --cache <file.json>                         skip files found clean before and unchanged since (size + dates)
 *   --full                                      with --cache: read every file again (the cache is rebuilt)
 *   --stats                                     timings per phase and per folder, on stderr
 *
 * Exit code: 0 = clean, 1 = suspicious findings, 2 = HIGH (likely infected).
 *
 * Note for maintainers: marker strings are written as regexes whose own source text cannot match them
 * (e.g. a literal letter inside [ ]), so this file never flags itself.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";

const SCANNER_VERSION = "2.0.0";

const IS_WIN = process.platform === "win32";
const IS_MAC = process.platform === "darwin";
const HOME = os.homedir();

// ---------- Args ----------
const argv = process.argv.slice(2);
// many reads in flight at once: the cold (first read after a reboot) cost is the antivirus, and it scales with parallel reads
process.env.UV_THREADPOOL_SIZE ||= "64";
const opt = { deep: false, report: null, allowlist: null, quiet: false, stats: false, cache: null, full: false, roots: [] };
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--deep") opt.deep = true;
  else if (a === "--quiet") opt.quiet = true;
  else if (a === "--stats") opt.stats = true; // timings per phase and per folder, on stderr
  else if (a === "--report") opt.report = argv[++i];
  else if (a === "--allowlist") opt.allowlist = argv[++i];
  else if (a === "--cache") opt.cache = argv[++i];
  else if (a === "--full") opt.full = true;
  else if (a.startsWith("--")) { process.stderr.write(`Unknown option ${a}\n`); process.exit(64); }
  else opt.roots.push(a);
}
const roots = opt.roots.length ? opt.roots.map((r) => path.resolve(r)) : [HOME];

// ---------- Indicators of compromise ----------
// Attacker servers, assembled at run time so this file never contains the address text itself
const C2_NET = ["95", "135", "181"].join(".");
const C2_IPS = [C2_NET + ".84", C2_NET + ".151"];
const C2_PREFIXES = [C2_NET + "."];
const IOC_RE = new RegExp(
  [
    String.raw`global\[\s*['"]!['"]\s*\]\s*=`, // loader version tag
    String.raw`global\.i\s*=\s*['"]A\d`, // campaign id
    String.raw`npm-w[s]`, // hidden runner / config file names
    String.raw`q4FZkx[X]`, // XOR key
    String.raw`/0x/cl[s]`, // stage-2 path
    String.raw`x-payload-b6[4]`,
    String.raw`95\.135\.181\.`,
    String.raw`_t_s\s*[:=]`,
    String.raw`var\s+bx\s*=\s*['"]-\d+-\d`, // second loader (21 Nov), hidden after 199 spaces
    String.raw`MHhhNTZmNjEzRDh[F]`, // base64 blockchain address used by the loader
  ].join("|")
);
const PAD_LOOSE = / {200,}\S/; // hundreds of spaces then anything (config files)
// 100+ spaces after real content, then code: the padding trick (catches the 199-space variant)
const PAD_CODE = /(?:^|[^ \r\n]) {100,}(?:var |let |const |function[\s(]|\(function|\(async|!function|global[.[]|eval\(|require\(|module\.|;)/m;
const LAUNCHER_RE = new RegExp([String.raw`nohup\s+nod[e]\b`, String.raw`Start-Process\s+(-FilePath\s+)?['"]?nod[e]`, String.raw`\bstartAp[i]\b`].join("|"));

const CONFIG_NAMES = new Set([
  "postcss.config.js", "postcss.config.mjs", "postcss.config.cjs",
  "tailwind.config.js", "tailwind.config.ts", "tailwind.config.mjs", "tailwind.config.cjs",
  "next.config.js", "next.config.mjs", "next.config.ts", "babel.config.js", "vite.config.js",
  "vite.config.ts", "vite.config.mjs", "eslint.config.js", "eslint.config.mjs", ".eslintrc.js",
  "webpack.config.js", "nuxt.config.js", "nuxt.config.ts", "svelte.config.js", "astro.config.mjs",
  "config.js", "init", "init.js", "index.js", "server.js", "app.js", "jest.config.js", "karma.conf.js",
]);
const BINARY_MAGIC = {
  ".woff2": ["wOF2"], ".woff": ["wOFF"], ".ttf": ["\x00\x01\x00\x00", "true", "OTTO"], ".otf": ["OTTO"],
  ".eot": null, ".png": ["\x89PNG"], ".jpg": ["\xff\xd8"], ".jpeg": ["\xff\xd8"], ".gif": ["GIF8"],
  ".ico": ["\x00\x00\x01\x00", "\x00\x00\x02\x00"], ".webp": ["RIFF"], ".mp3": null, ".mp4": null,
};
const SKIP_DIRS = new Set([
  ".git", ".next", ".nuxt", ".turbo", ".cache", ".npm", ".nvm", ".pnpm-store", ".yarn", ".cargo",
  ".rustup", ".gradle", ".m2", ".Trash", "$Recycle.Bin", "System Volume Information", ".vscode-server",
  ".docker", ".android", ".local", ".rbenv", ".pyenv", "venv", ".venv", "__pycache__",
]);
// Big personal / system folders: skipped only directly inside the home folder (a repo may have its own "Library" or "go")
const HOME_ONLY_SKIP = new Set(["Library", "AppData", "Applications", "Pictures", "Music", "Movies", "Videos", "Photos Library.photoslibrary", "go", "Android"]);
const MAX_DEPTH = 16;
const SCRIPT_EXT = new Set([".js", ".mjs", ".cjs", ".ts", ".bat", ".cmd", ".ps1", ".sh", ".vbs"]);

// ---------- Findings ----------
const findings = [];
const add = (severity, category, where, detail) => findings.push({ severity, category, where, detail });
const short = (s, n = 300) => (s.length > n ? s.slice(0, n) + " ...[truncated]" : s);
const run = (cmd, a, o = {}) => {
  try {
    return execFileSync(cmd, a, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 64 << 20, timeout: 60000, ...o });
  } catch (e) {
    return e.stdout ? String(e.stdout) : "";
  }
};
const STATS = { dirs: 0, files: 0, reads: 0, bytes: 0 };
const PRE = new Map(); // path -> { buf, size }: read ahead by the parallel folder scan
const readSafe = (p, max = 2 << 20) => {
  const pre = PRE.get(p);
  if (pre) return pre.buf && pre.size <= max ? pre.buf.toString("utf8") : null;
  try {
    const st = fs.statSync(p);
    if (!st.isFile() || st.size > max) return null;
    STATS.reads++; STATS.bytes += st.size;
    return fs.readFileSync(p, "utf8");
  } catch { return null; }
};
const log = (...m) => { if (!opt.quiet) process.stderr.write(m.join(" ") + "\n"); };

// ---------- 1. Implant files on disk ----------
function scanImplantDirs() {
  log("[1/6] Looking for implant files...");
  const candidates = [HOME, process.env.APPDATA, process.env.LOCALAPPDATA, process.env.TEMP, os.tmpdir()]
    .filter(Boolean)
    .flatMap((b) => [path.join(b, ".node_modules"), path.join(b, "node_modules"), b]);
  const seen = new Set();
  for (const dir of candidates) {
    if (seen.has(dir)) continue; seen.add(dir);
    let names; try { names = fs.readdirSync(dir); } catch { continue; }
    for (const n of names) {
      if (/^\.npm-w[s]/i.test(n)) add("HIGH", "implant-file", path.join(dir, n), "Implant file (hidden runner/config/pid of the backdoor)");
    }
    if (path.basename(dir) === ".node_modules") {
      const pj = readSafe(path.join(dir, "package.json"));
      if (pj && /socket\.io-client/.test(pj)) add("HIGH", "implant-file", path.join(dir, "package.json"), "Hidden ~/.node_modules with socket.io-client - implant dependency folder");
    }
  }
}

// ---------- 2. Running processes ----------
function listProcesses() {
  if (IS_WIN) {
    const out = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,@{n='Start';e={$_.CreationDate.ToString('s')}} | ConvertTo-Json -Compress"]);
    try {
      const arr = [].concat(JSON.parse(out || "[]"));
      return arr.map((p) => ({ pid: String(p.ProcessId), ppid: String(p.ParentProcessId), start: p.Start || "", cmd: p.CommandLine || p.Name || "" }));
    } catch { return []; }
  }
  const out = run("ps", ["-axww", "-o", "pid=,ppid=,lstart=,command="]);
  return out.split("\n").filter(Boolean).map((l) => {
    const t = l.trim().split(/\s+/);
    return { pid: t[0], ppid: t[1], start: t.slice(2, 7).join(" "), cmd: t.slice(7).join(" ") };
  });
}
function scanProcesses(procs) {
  log("[2/6] Checking running processes...");
  const flagged = new Set();
  // Never flag ourselves or our parent chain (implant-scan's own cli / shell)
  const mine = new Set([String(process.pid), String(process.ppid)]);
  for (const p of procs) {
    const c = p.cmd;
    if (!c || mine.has(String(p.pid))) continue;
    let why = null;
    if (IOC_RE.test(c)) why = "Command line contains implant markers";
    else if (/\bnode(\.exe)?["']?\s+(-e|--eval)\b/i.test(c) && /require\(["']https?["']\)|eval\(|\.node_modules/.test(c)) why = "node -e running inline network/eval code (implant loader pattern)";
    else if (/\bnode(\.exe)?["']?\s+\S*\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|webp|svg|css|txt|md)\b/i.test(c)) why = "node is executing a non-JavaScript file (fake font/image dropper)";
    else if (/[\\/]\.node_modules[\\/]/.test(c)) why = "Process running from hidden ~/.node_modules";
    else if (/osascript/.test(c) && /NSPasteboard/.test(c)) why = "osascript clipboard watcher (clipboard stealer)";
    else if (/powershell|pwsh/i.test(c) && /Get-Clipboard|Clipboard\]::GetText/i.test(c) && /while|Start-Sleep/i.test(c)) why = "PowerShell clipboard watcher loop";
    if (why) { flagged.add(String(p.pid)); add("HIGH", "process", `PID ${p.pid} (parent ${p.ppid}, started ${p.start})`, `${why}: ${short(c)}`); }
  }
  return flagged;
}

// ---------- 3. Network connections ----------
function scanNetwork(procs, flagged) {
  log("[3/6] Checking network connections...");
  const byPid = new Map(procs.map((p) => [String(p.pid), p]));
  const conns = [];
  if (IS_WIN) {
    for (const l of run("netstat", ["-ano", "-p", "tcp"]).split("\n")) {
      const t = l.trim().split(/\s+/);
      if (t[0] === "TCP" && t.length >= 5) conns.push({ remote: t[2], state: t[3], pid: t[4] });
    }
  } else {
    for (const l of run("lsof", ["-nP", "-iTCP"]).split("\n").slice(1)) {
      const t = l.trim().split(/\s+/);
      const name = t.slice(8).join(" ");
      const m = name.match(/->(\S+)/);
      if (m) conns.push({ remote: m[1], state: (name.match(/\((\w+)\)/) || [])[1] || "", pid: t[1] });
    }
  }
  for (const c of conns) {
    const ip = c.remote.replace(/^\[|\]?:\d+$/g, "").replace(/:\d+$/, "").replace(/^::ffff:/i, "");
    const proc = byPid.get(String(c.pid));
    const cmd = proc ? short(proc.cmd, 160) : "?";
    if (C2_IPS.includes(ip) || C2_PREFIXES.some((p) => ip.startsWith(p)))
      add("HIGH", "network", `PID ${c.pid} -> ${c.remote} (${c.state})`, `Connection to known attacker server. Process: ${cmd}`);
    else if (flagged.has(String(c.pid)))
      add("HIGH", "network", `PID ${c.pid} -> ${c.remote} (${c.state})`, `Suspicious process has an open connection. Process: ${cmd}`);
  }
}

// ---------- 4. Persistence (auto-start) ----------
const persistSuspicious = (s) => IOC_RE.test(s) || /[\\/]\.node_modules[\\/]|node(\.exe)?["']?\s+(-e|--eval)\b/i.test(s) || /\bnode(\.exe)?["']?\s+\S*\.(woff2?|ttf|png|jpe?g|ico)\b/i.test(s);
function scanPersistence() {
  log("[4/6] Checking auto-start / persistence...");
  if (IS_WIN) {
    for (const key of [
      "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
    ]) {
      for (const l of run("reg", ["query", key]).split("\n")) if (/REG_/.test(l) && (persistSuspicious(l) || /\bnode(\.exe)?\b|wscript|mshta|powershell.*-enc/i.test(l))) add(persistSuspicious(l) ? "HIGH" : "MEDIUM", "autostart", key, short(l.trim()));
    }
    const startupDirs = [path.join(process.env.APPDATA || "", "Microsoft\\Windows\\Start Menu\\Programs\\Startup"), path.join(process.env.ProgramData || "C:\\ProgramData", "Microsoft\\Windows\\Start Menu\\Programs\\StartUp")];
    for (const d of startupDirs) {
      let names; try { names = fs.readdirSync(d); } catch { continue; }
      for (const n of names) {
        if (/desktop\.ini$/i.test(n)) continue;
        const txt = readSafe(path.join(d, n), 1 << 20) || "";
        add(persistSuspicious(txt) || /\.(js|vbs|bat|cmd|ps1)$/i.test(n) ? "HIGH" : "INFO", "autostart", path.join(d, n), "Startup folder entry");
      }
    }
    const tasks = run("schtasks", ["/query", "/fo", "CSV", "/v"]);
    for (const l of tasks.split("\n")) if (persistSuspicious(l) || /\\node\.exe|node\.exe"?\s/i.test(l)) add(persistSuspicious(l) ? "HIGH" : "MEDIUM", "scheduled-task", "Task Scheduler", short(l.trim(), 400));
  } else {
    const dirs = [path.join(HOME, "Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons", path.join(HOME, ".config/autostart"), path.join(HOME, ".config/systemd/user")];
    for (const d of dirs) {
      let names; try { names = fs.readdirSync(d); } catch { continue; }
      for (const n of names) {
        const txt = readSafe(path.join(d, n), 1 << 20) || "";
        if (persistSuspicious(txt) || /<string>[^<]*\bnode<\/string>|osascript/.test(txt)) add("HIGH", "autostart", path.join(d, n), "Launch agent/daemon starts node/osascript or contains implant markers");
      }
    }
    const cron = run("crontab", ["-l"]);
    if (persistSuspicious(cron) || /\bnode\b/.test(cron)) add("HIGH", "autostart", "crontab", short(cron));
    for (const f of [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish"]) {
      const txt = readSafe(path.join(HOME, f));
      if (txt && persistSuspicious(txt)) add("HIGH", "autostart", path.join(HOME, f), "Shell startup file contains implant markers");
    }
    if (IS_MAC) {
      const items = run("osascript", ["-e", 'tell application "System Events" to get the path of every login item']).trim();
      if (items) add("INFO", "login-items", "System Settings > General > Login Items", short(items, 600));
    }
  }
}

// ---------- 4b. Trojanized Electron apps (editor main.js patched to load *.inz.cjs) ----------
function scanApps() {
  log("[4b] Checking installed apps (VS Code, Cursor, Slack...) for trojan patches...");
  const bases = IS_WIN
    ? [path.join(process.env.LOCALAPPDATA || "", "Programs"), process.env.ProgramFiles, process.env["ProgramFiles(x86)"], process.env.LOCALAPPDATA]
    : IS_MAC ? ["/Applications", path.join(HOME, "Applications")]
    : ["/usr/share", "/opt", path.join(HOME, ".local/share"), "/snap"];
  const resDirs = [];
  for (const b of bases.filter(Boolean)) {
    let apps; try { apps = fs.readdirSync(b); } catch { continue; }
    for (const a of apps) {
      const root = path.join(b, a);
      const cands = IS_MAC ? [path.join(root, "Contents/Resources")] : [path.join(root, "resources"), root];
      for (const c of cands) if (fs.existsSync(path.join(c, "app")) || fs.existsSync(path.join(c, "app.asar"))) resDirs.push(c);
      if (IS_WIN) {
        let subs = []; try { subs = fs.readdirSync(root).filter((s) => /^app-\d/.test(s)); } catch {}
        for (const s of subs) resDirs.push(path.join(root, s, "resources"));
      }
    }
  }
  const walkApp = (dir, depth) => {
    if (depth > 3) return;
    let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { if (e.name !== "node_modules" && e.name !== "extensions") walkApp(full, depth + 1); continue; }
      if (/\.inz(\.|$)/i.test(e.name)) add("HIGH", "trojanized-app", full, "Injected payload / backup file left by the implant (*.inz.*) - reinstall this app");
      else if (/^(main|index|bootstrap[\w-]*|cli)\.(c|m)?js$/i.test(e.name)) {
        let head = ""; try { const fd = fs.openSync(full, "r"); const b = Buffer.alloc(2048); const n = fs.readSync(fd, b, 0, 2048, 0); fs.closeSync(fd); head = b.subarray(0, n).toString("utf8"); } catch {}
        if (/__in[z]|global\[\s*['"](e|!)['"]\s*\]\s*=|global\.i\s*=\s*['"]A\d/.test(head) || IOC_RE.test(head)) add("HIGH", "trojanized-app", full, "App entry file was patched to load the implant on every launch - reinstall this app");
      }
    }
  };
  for (const r of resDirs) walkApp(path.join(r, "app"), 0);
  if (IS_MAC) for (const app of ["Visual Studio Code.app", "Visual Studio Code - Insiders.app", "Cursor.app", "Windsurf.app"]) {
    const p = path.join("/Applications", app);
    if (!fs.existsSync(p)) continue;
    try { execFileSync("codesign", ["--verify", "--deep", "--strict", p], { stdio: "ignore", timeout: 120000 }); }
    catch { add("HIGH", "trojanized-app", p, "Code signature is broken (app files were modified) - delete and reinstall from the official site"); }
  }
}

// ---------- 5. Editor settings ----------
function scanEditorSettings() {
  log("[5/6] Checking VS Code / Cursor settings...");
  const bases = IS_WIN ? [process.env.APPDATA] : IS_MAC ? [path.join(HOME, "Library/Application Support")] : [path.join(HOME, ".config")];
  for (const b of bases.filter(Boolean)) for (const app of ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"]) {
    const f = path.join(b, app, "User", "settings.json");
    const txt = readSafe(f);
    if (txt == null) continue;
    const m = txt.match(/"task\.allowAutomaticTasks"\s*:\s*"(\w+)"/);
    if (!m || m[1] !== "off") add(m && m[1] === "on" ? "MEDIUM" : "INFO", "editor-setting", f, `task.allowAutomaticTasks is "${m ? m[1] : "not set"}" - set it to "off" so repos cannot auto-run tasks on folder open`);
    if (/"security\.workspace\.trust\.enabled"\s*:\s*false/.test(txt)) add("MEDIUM", "editor-setting", f, "Workspace Trust is disabled - any opened repo is trusted automatically");
  }
}

// ---------- 6. Repositories / project folders ----------
let filesChecked = 0;
const SELF = path.resolve(process.argv[1] || "");
function checkGitDir(gitDir) {
  // Code can run from git itself: hooks and core.fsmonitor (both local, never cloned - so a hit means local tampering)
  const cfg = readSafe(path.join(gitDir, "config"), 1 << 20);
  if (cfg) {
    const fm = cfg.match(/^\s*fsmonitor\s*=\s*(.+)$/im);
    if (fm && !/^(true|false|0|1)$/i.test(fm[1].trim())) add("MEDIUM", "git-config", path.join(gitDir, "config"), `core.fsmonitor runs a program on git commands: ${short(fm[1].trim(), 160)}`);
  }
  let hooks; try { hooks = fs.readdirSync(path.join(gitDir, "hooks")); } catch { return; }
  for (const h of hooks) {
    if (h.endsWith(".sample")) continue;
    const full = path.join(gitDir, "hooks", h);
    const txt = readSafe(full, 1 << 20); if (txt == null) continue;
    filesChecked++;
    if (IOC_RE.test(txt) || PAD_CODE.test(txt) || LAUNCHER_RE.test(txt) || /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]*\|\s*(sh|bash|node|iex)\b|\bnode(\.exe)?\s+(-e|--eval)\b/i.test(txt))
      add("HIGH", "git-hook", full, "Git hook runs hidden or downloaded code on git commands");
  }
}
function checkFile(full, name) {
  if (full === SELF || /^implant-scan-report-/.test(name)) return;
  const lower = name.toLowerCase();
  const ext = path.extname(lower);
  const dir = path.dirname(full);
  // a) VS Code auto-run tasks (tasks.json, and leftover blocks in settings.json)
  if ((lower === "tasks.json" || lower === "settings.json") && /[\\/]\.vscode$/.test(dir)) {
    const txt = readSafe(full); if (!txt) return;
    filesChecked++;
    if (/"runOn"\s*:\s*"folderOpen"/.test(txt)) {
      const cmds = [...txt.matchAll(/"command"\s*:\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
      const bad = cmds.some((c) => /\bnode\b.*\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|webp|svg|css|txt|md|json)\b/i.test(c) || /curl|wget|iwr|Invoke-WebRequest|\|\s*(sh|bash|node)|powershell/i.test(c)) || /"hide"\s*:\s*true/.test(txt) || /"reveal"\s*:\s*"never"/.test(txt);
      add(bad ? "HIGH" : "MEDIUM", "vscode-autorun-task", full, `Task runs automatically when the folder is opened${bad ? " (hidden / runs a non-JS file - DROPPER)" : ""}: ${short(cmds.join(" | "))}`);
    }
    if (lower === "settings.json" && /"task\.allowAutomaticTasks"\s*:\s*"on"/.test(txt)) add("MEDIUM", "vscode-autorun-task", full, "Repo turns on automatic tasks (task.allowAutomaticTasks: on)");
    return;
  }
  // b) Fake binary assets that are really JavaScript
  if (ext in BINARY_MAGIC) {
    let fd; try {
      const pre = PRE.get(full);
      let buf, n;
      if (pre && pre.buf) { buf = pre.buf; n = buf.length; }
      else { fd = fs.openSync(full, "r"); buf = Buffer.alloc(8192); n = fs.readSync(fd, buf, 0, 8192, 0); }
      const head = buf.subarray(0, n).toString("latin1");
      // Real fonts/images/media are binary (contain NUL bytes). A NUL-free file that reads like JavaScript is a
      // dropper, whatever its first bytes claim (e.g. "GIF8=1;..." or "true;..." are valid JS).
      const looksText = n > 0 && !buf.subarray(0, n).includes(0);
      if (looksText && /global\[|function\s*\(|require\(|=>|var\s+\w+\s*=|eval\(/.test(head))
        add("HIGH", "fake-asset", full, `File named ${ext} is actually JavaScript text (dropper disguised as asset)`);
    } catch {} finally { if (fd !== undefined) try { fs.closeSync(fd); } catch {} }
    return;
  }
  // c) Gradle build files with hidden node launchers
  if (ext === ".gradle" || lower.endsWith(".gradle.kts")) {
    const txt = readSafe(full); if (txt == null) return;
    filesChecked++;
    if (LAUNCHER_RE.test(txt) || IOC_RE.test(txt) || PAD_CODE.test(txt)) add("HIGH", "build-hook", full, "Gradle build starts a hidden node process or contains implant code");
    return;
  }
  const isConfig = CONFIG_NAMES.has(lower);
  const isPkg = lower === "package.json";
  const isGitignore = lower === ".gitignore";
  const isScript = SCRIPT_EXT.has(ext);
  const noExt = ext === "" && !lower.startsWith(".");
  if (!isConfig && !isPkg && !isGitignore && !isScript && !noExt) return;
  const txt = readSafe(full, noExt && !isConfig ? 512 << 10 : 4 << 20); if (txt == null) return;
  if (noExt && !isConfig && txt.includes("\u0000")) return; // binary
  filesChecked++;
  if (isGitignore) { if (/^\s*config\.bat\s*$/m.test(txt)) add("MEDIUM", "gitignore", full, "`config.bat` in .gitignore - a tell-tale left by this malware family"); return; }
  if (isPkg) {
    let scriptsText = null;
    try { const j = JSON.parse(txt); if (j && typeof j.scripts === "object") scriptsText = JSON.stringify(j.scripts, null, 1); } catch {}
    const m = scriptsText ? [scriptsText] : txt.match(/"scripts"\s*:\s*\{[^}]*\}/s);
    if (m && /"[^"]+"\s*:\s*"[^"]*node\s+(init|\.\/init)\b/.test(m[0])) add("HIGH", "package-script", full, "npm scripts run `node init` first (implant hook)");
    if (m && /"(pre|post)?install"\s*:\s*"[^"]*node\s+\S*\.(woff2?|ttf|png|jpe?g|ico|css)\b/.test(m[0])) add("HIGH", "package-script", full, "install hook executes a non-JS file");
    if (m && LAUNCHER_RE.test(m[0])) add("HIGH", "package-script", full, "npm scripts start a hidden node process (nohup / Start-Process)");
    if (IOC_RE.test(txt)) add("HIGH", "ioc", full, "package.json contains implant markers");
    return;
  }
  const ioc = IOC_RE.test(txt);
  const padCode = PAD_CODE.test(txt);
  const padded = padCode || (isConfig && PAD_LOOSE.test(txt));
  if (noExt && !isConfig) {
    // Payload-only files (e.g. a Gradle launcher target): JavaScript from the first line, plus markers or padding.
    const jsStart = /^\s*(?:\/\/|\/\*|var |let |const |function|\(|!|global|require\(|module\.|import |['"]use strict)/.test(txt);
    if (padCode) add("HIGH", "infected-file", full, "File without extension has code hidden after 100+ spaces (payload-only file)");
    else if (ioc && jsStart) add("HIGH", "infected-file", full, "File without extension is JavaScript with implant markers (payload-only file, e.g. a launcher target)");
    else if (ioc) add("MEDIUM", "ioc", full, "File without extension contains an implant marker string (check manually)");
    return;
  }
  if (ioc && (isConfig || padded)) add("HIGH", "infected-file", full, `Contains implant markers${padded ? " hidden after a long run of spaces" : ""}`);
  else if (padded) add("HIGH", "infected-file", full, "Code hidden after 100+ spaces (padding trick)");
  else if (ioc) add("MEDIUM", "ioc", full, "Contains an implant marker string (check manually)");
  if (isScript && LAUNCHER_RE.test(txt) && !ioc && !padded) add("MEDIUM", "launcher", full, "Script starts node in the background (nohup / Start-Process) - check it is expected");
}
// ---------- Fast folder scan: parallel I/O + a cache of files already found clean ----------
// Timings on a Windows PC with Defender (Nov 2026): a file read for the first time after a reboot costs ~11.5 ms
// (the antivirus checks every opened file), a cached one ~0.1 ms, and reading its size/dates only ~0.1 ms even cold.
// So: list folders and read files 64 at a time (4x faster cold), and do not open a file again while its size,
// modified time and change time are the same as when it was last found clean. A file with a finding is never
// cached; the cache is dropped when this scanner changes, and after 7 days (then every file is read again).
const IO_SLOTS = 64;
let freeSlots = IO_SLOTS;
const waiting = [];
async function io(fn) {
  if (freeSlots > 0) freeSlots--; else await new Promise((r) => waiting.push(r));
  try { return await fn(); } finally { const next = waiting.shift(); if (next) next(); else freeSlots++; }
}
const CACHE_MAX_AGE = 7 * 24 * 3600 * 1000;
const scannerId = (() => { try { return crypto.createHash("sha256").update(fs.readFileSync(SELF)).digest("hex").slice(0, 16); } catch { return "unknown"; } })();
let cacheOld = {};
const cacheNew = {};
const CACHE_INFO = { used: false, hits: 0, why: "" };
function loadCache() {
  if (!opt.cache) return;
  if (opt.full) { CACHE_INFO.why = "full scan asked for"; return; }
  let c; try { c = JSON.parse(fs.readFileSync(opt.cache, "utf8")); } catch { CACHE_INFO.why = "first scan"; return; }
  if (c.scanner !== scannerId) { CACHE_INFO.why = "scanner changed"; return; }
  if (!(Date.now() - c.created < CACHE_MAX_AGE)) { CACHE_INFO.why = "weekly full scan"; return; }
  cacheOld = c.files || {};
  CACHE_INFO.used = true;
  CACHE_INFO.created = c.created;
}
function saveCache() {
  if (!opt.cache) return;
  const created = CACHE_INFO.used ? CACHE_INFO.created : Date.now(); // the 7 days count from the last full read
  const tmp = opt.cache + ".tmp";
  try {
    fs.mkdirSync(path.dirname(opt.cache), { recursive: true });
    fs.writeFileSync(tmp, JSON.stringify({ scanner: scannerId, created, files: cacheNew }));
    fs.renameSync(tmp, opt.cache);
  } catch (e) { log("Could not save the scan cache: " + e.message); }
}
const keyOf = (st) => `${st.size}:${st.mtimeMs}:${st.ctimeMs}`;

/** How much of a file checkFile needs: null = it only looks at the name; else { max, head }. Speed only (see readSafe). */
function readPlan(full, name) {
  const lower = name.toLowerCase();
  const ext = path.extname(lower);
  if ((lower === "tasks.json" || lower === "settings.json") && /[\\/]\.vscode$/.test(path.dirname(full))) return { max: 2 << 20 };
  if (ext in BINARY_MAGIC) return { max: Infinity, head: 8192 };
  if (ext === ".gradle" || lower.endsWith(".gradle.kts")) return { max: 2 << 20 };
  const isConfig = CONFIG_NAMES.has(lower);
  const noExt = ext === "" && !lower.startsWith(".");
  if (!isConfig && lower !== "package.json" && lower !== ".gitignore" && !SCRIPT_EXT.has(ext) && !noExt) return null;
  return { max: noExt && !isConfig ? 512 << 10 : 4 << 20 };
}

async function scanOneFile(full, name) {
  if (full === SELF) return;
  const plan = readPlan(full, name);
  if (!plan) { checkFile(full, name); return; } // name-only checks: nothing to read
  let st; try { st = await io(() => fs.promises.stat(full)); } catch { return; }
  if (!st.isFile()) return;
  const key = keyOf(st);
  if (cacheOld[full] === key) { cacheNew[full] = key; CACHE_INFO.hits++; filesChecked++; return; }
  let buf = null;
  if (st.size <= plan.max) {
    try {
      buf = await io(async () => {
        if (!plan.head) return fs.promises.readFile(full);
        const fh = await fs.promises.open(full, "r");
        try { const b = Buffer.alloc(plan.head); const { bytesRead } = await fh.read(b, 0, plan.head, 0); return b.subarray(0, bytesRead); } finally { await fh.close(); }
      });
      STATS.reads++; STATS.bytes += buf.length;
    } catch { buf = null; }
  }
  const before = findings.length;
  PRE.set(full, { buf, size: st.size });
  try { checkFile(full, name); } finally { PRE.delete(full); }
  if (findings.length === before && buf) cacheNew[full] = key; // clean: no need to read it again while unchanged
}

async function walk(dir, depth) {
  if (depth > MAX_DEPTH) return;
  let ents; try { ents = await io(() => fs.promises.readdir(dir, { withFileTypes: true })); } catch { return; }
  STATS.dirs++; STATS.files += ents.length;
  const jobs = [];
  for (const e of ents) {
    const full = path.join(dir, e.name);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) {
      if (e.name === ".git") { checkGitDir(full); continue; }
      if (SKIP_DIRS.has(e.name) || (!opt.deep && (e.name === "node_modules" || e.name === "bower_components"))) continue;
      if (HOME_ONLY_SKIP.has(e.name) && path.resolve(dir) === path.resolve(HOME)) continue;
      if (e.name === ".node_modules") continue; // reported by step 1
      if (e.name === "file-history" && path.basename(dir) === ".claude") continue; // Claude Code's own edit backups
      jobs.push(walk(full, depth + 1));
    } else if (e.isFile()) jobs.push(scanOneFile(full, e.name));
  }
  await Promise.all(jobs);
}
async function scanRepos() {
  log(`[6/6] Scanning project folders: ${roots.join(", ")}${opt.deep ? " (deep)" : ""}...`);
  loadCache();
  await Promise.all(roots.map(async (r) => {
    let st; try { st = fs.statSync(r); } catch { return; }
    const t = Date.now(), b = { ...STATS };
    if (st.isFile()) await scanOneFile(r, path.basename(r)); // a single file given as a root (e.g. a loose script at a drive's top)
    else await walk(r, 0);
    if (opt.stats) process.stderr.write(`[stats] ${((Date.now() - t) / 1000).toFixed(1)}s  dirs ${STATS.dirs - b.dirs}  entries ${STATS.files - b.files}  read ${STATS.reads - b.reads} files / ${((STATS.bytes - b.bytes) / 1048576).toFixed(0)} MB  ${r}\n`);
  }));
  saveCache();
}

// ---------- Allowlist (by SHA-256, never by path) ----------
function applyAllowlist() {
  if (!opt.allowlist) return 0;
  let set;
  try {
    const j = JSON.parse(fs.readFileSync(opt.allowlist, "utf8"));
    const list = Array.isArray(j) ? j.map((x) => (typeof x === "string" ? x : x.sha256)) : (j.sha256 || []).map((x) => (typeof x === "string" ? x : x.sha256));
    set = new Set(list.filter(Boolean).map((s) => s.toLowerCase()));
  } catch (e) { log(`Could not read allowlist ${opt.allowlist}: ${e.message}`); return 0; }
  let dropped = 0;
  for (let i = findings.length - 1; i >= 0; i--) {
    const f = findings[i];
    let st; try { st = fs.statSync(f.where); } catch { continue; }
    if (!st.isFile()) continue;
    const h = crypto.createHash("sha256").update(fs.readFileSync(f.where)).digest("hex");
    f.sha256 = h;
    if (set.has(h)) { findings.splice(i, 1); dropped++; }
  }
  return dropped;
}

// ---------- Run ----------
const t0 = Date.now();
const phase = async (name, fn) => { const t = Date.now(); const r = await fn(); if (opt.stats) process.stderr.write(`[stats] phase ${name}: ${((Date.now() - t) / 1000).toFixed(1)}s\n`); return r; };
await phase("implant-files", scanImplantDirs);
const procs = await phase("list-processes", listProcesses);
const flagged = await phase("processes", () => scanProcesses(procs));
await phase("network", () => scanNetwork(procs, flagged));
await phase("persistence", scanPersistence);
await phase("apps", scanApps);
await phase("editor-settings", scanEditorSettings);
await phase("folders", scanRepos);
if (opt.stats) process.stderr.write(`[stats] total: dirs ${STATS.dirs}  entries ${STATS.files}  read ${STATS.reads} files / ${(STATS.bytes / 1048576).toFixed(0)} MB  cache: ${CACHE_INFO.used ? `${CACHE_INFO.hits} unchanged files skipped` : `not used (${CACHE_INFO.why || "no --cache"})`}\n`);
const allowlisted = applyAllowlist();

const order = { HIGH: 0, MEDIUM: 1, INFO: 2 };
findings.sort((a, b) => order[a.severity] - order[b.severity] || (a.where < b.where ? -1 : a.where > b.where ? 1 : 0)); // stable: files are checked in parallel
const high = findings.filter((f) => f.severity === "HIGH").length;
const med = findings.filter((f) => f.severity === "MEDIUM").length;
const verdict = high ? "LIKELY INFECTED" : med ? "SUSPICIOUS - review MEDIUM items" : "CLEAN (no implant indicators found)";

const lines = [];
lines.push("=".repeat(78));
lines.push(`Implant scan ${SCANNER_VERSION}  |  ${os.hostname()}  |  ${os.userInfo().username}  |  ${os.type()} ${os.release()} (${process.arch})`);
lines.push(`Time: ${new Date().toString()}  |  Node ${process.version}  |  ${filesChecked} files checked in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
lines.push(`Scanned: ${roots.join(", ")}${opt.deep ? " (deep)" : ""}${allowlisted ? `  |  ${allowlisted} allowlisted finding(s) hidden` : ""}`);
lines.push(CACHE_INFO.used ? `Quick scan: ${CACHE_INFO.hits} files unchanged since they were last found clean were not read again (full scan every 7 days)` : `Full scan: every file read${CACHE_INFO.why ? ` (${CACHE_INFO.why})` : ""}`);
lines.push("=".repeat(78));
lines.push(`VERDICT: ${verdict}   (HIGH ${high} | MEDIUM ${med} | INFO ${findings.length - high - med})`);
lines.push("");
for (const f of findings) lines.push(`[${f.severity}] ${f.category}\n   where : ${f.where}\n   detail: ${f.detail}\n`);
if (high) {
  lines.push("-".repeat(78));
  lines.push("WHAT TO DO (this scanner changed nothing):");
  lines.push(" 1. Stop the flagged PIDs  (mac/linux: kill <PID>   windows: taskkill /F /PID <PID>)");
  lines.push(" 2. Disconnect from the network; from ANOTHER device revoke GitHub/Bitbucket SSH keys, tokens and sessions.");
  lines.push(" 3. Change the computer login password, then every password saved in the keychain / browser.");
  lines.push(" 4. Rotate every secret in .env files on this machine.");
  lines.push(" 5. Quarantine (move, don't run) the implant folder and dropper files listed above; remove the auto-run task.\n    If an app is listed as trojanized: quit it, delete it, reinstall from the official website.");
  lines.push(" 6. In VS Code / Cursor settings set  \"task.allowAutomaticTasks\": \"off\".");
}
const report = lines.join("\n");
console.log(report);

let base = opt.report;
if (!base) {
  // Desktop/implant-scan-reports, created if missing (the same folder as the implant-scan command)
  const desk = [path.join(HOME, "OneDrive", "Desktop"), path.join(HOME, "Desktop")].find((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } }) || path.join(HOME, "Desktop");
  const stamp = new Date().toISOString().replace(/[:T]/g, "-").slice(0, 19);
  base = path.join(desk, "implant-scan-reports", `implant-scan-report-${os.hostname().replace(/[^\w.-]/g, "_")}-${stamp}`);
}
try {
  fs.mkdirSync(path.dirname(base), { recursive: true });
  fs.writeFileSync(base + ".txt", report + "\n");
  fs.writeFileSync(base + ".json", JSON.stringify({ scanner: SCANNER_VERSION, host: os.hostname(), user: os.userInfo().username, platform: process.platform, time: new Date().toISOString(), roots, verdict, high, medium: med, allowlisted, findings }, null, 2));
  log(`\nReport saved: ${base}.txt  (+ .json)`);
} catch (e) { log("Could not save report: " + e.message); }
process.exit(high ? 2 : med ? 1 : 0);
