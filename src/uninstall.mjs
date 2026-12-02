// Helpers for `implant-scan uninstall`: everything implant-scan created outside its install folder, removed again.
// macOS, Windows and Linux. Nothing here touches a file or entry that implant-scan did not create.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { IS_WIN, runProg } from "./lib.mjs";

/** Make locked quarantine copies deletable again (they are read-only / unreadable on purpose). */
export function unlockTree(dir) {
  if (!fs.existsSync(dir)) return;
  if (IS_WIN) { runProg("icacls", [dir, "/reset", "/T", "/C", "/Q"], { timeout: 120000 }); return; }
  const walk = (d) => {
    try { fs.chmodSync(d, 0o700); } catch {}
    let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const f = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) walk(f); else { try { fs.chmodSync(f, 0o600); } catch {} }
    }
  };
  walk(dir);
}

/** Remove our bin folder from the Windows user PATH. Raw (unexpanded) value, so %VAR% entries stay as they are. */
export function removeFromWinPath(bin) {
  const ps = "$b=$env:IS_BIN; $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true); $u=[string]$k.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $parts=@($u -split ';' | Where-Object { $_ -ne '' }); $keep=@($parts | Where-Object { $_.TrimEnd('\\') -ne $b.TrimEnd('\\') }); if ($keep.Count -ne $parts.Count) { $k.SetValue('Path',($keep -join ';'),[Microsoft.Win32.RegistryValueKind]::ExpandString); 'removed' } else { 'absent' }";
  const r = runProg("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { env: { ...process.env, IS_BIN: bin }, timeout: 30000 });
  return r.code === 0 ? r.stdout.trim() : "failed";
}

/** Remove folders the installer created (deepest first), only while they are empty. */
export function removeCreatedDirs(dirs = []) {
  const done = [];
  for (const d of [...dirs].sort((a, b) => b.length - a.length)) {
    try { if (fs.readdirSync(d).length === 0) { fs.rmdirSync(d); done.push(d); } } catch {}
  }
  return done;
}

// ---------- AI agent traces of implant-scan's own sessions ----------
// Each agent session ran in <install>/session/<time>. Agents keep their own records of a session elsewhere;
// only records that point into that session folder are removed.
const norm = (s) => { const x = String(s).replace(/\\/g, "/").replace(/\/+$/, ""); return IS_WIN ? x.toLowerCase() : x; };
const under = (p, root) => { const a = norm(p), r = norm(root); return a === r || a.startsWith(r + "/"); };

/** Rewrite a text file without the lines `drop` returns true for. Retries if the file changes while we work. */
function filterLines(file, drop) {
  for (let i = 0; i < 3; i++) {
    let st; try { st = fs.statSync(file); } catch { return 0; }
    const txt = fs.readFileSync(file, "utf8");
    const lines = txt.split("\n");
    const keep = lines.filter((l) => { if (!l.trim()) return true; try { return !drop(JSON.parse(l)); } catch { return true; } });
    const removed = lines.length - keep.length;
    if (!removed) return 0;
    const tmp = `${file}.implant-scan-${process.pid}`;
    fs.writeFileSync(tmp, keep.join("\n"));
    const now = fs.statSync(file);
    if (now.size !== st.size || now.mtimeMs !== st.mtimeMs) { fs.rmSync(tmp, { force: true }); continue; } // someone appended: try again
    fs.renameSync(tmp, file);
    return removed;
  }
  return 0;
}
/** Rewrite a JSON file with one change, atomically, if it did not change while we worked. */
function editJson(file, edit) {
  for (let i = 0; i < 3; i++) {
    let st; try { st = fs.statSync(file); } catch { return 0; }
    let j; try { j = JSON.parse(fs.readFileSync(file, "utf8")); } catch { return 0; }
    const n = edit(j);
    if (!n) return 0;
    const tmp = `${file}.implant-scan-${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(j, null, 2));
    const now = fs.statSync(file);
    if (now.size !== st.size || now.mtimeMs !== st.mtimeMs) { fs.rmSync(tmp, { force: true }); continue; }
    fs.renameSync(tmp, file);
    return n;
  }
  return 0;
}

/**
 * Mark ONE folder (implant-scan's own) as trusted in ~/.claude.json, so Claude Code does not ask "Quick safety check:
 * trust this folder?". This is the way Claude Code's docs give to trust a folder by hand:
 * projects["<folder>"].hasTrustDialogAccepted = true (https://code.claude.com/docs/en/permissions.md). Never creates
 * the file (Claude Code makes it on its first run), never touches a file it cannot read, keeps everything else, and
 * writes in one step. The key is the real path, with / also on Windows, as Claude Code writes it. Returns true if added.
 */
// Claude Code keeps .claude.json in CLAUDE_CONFIG_DIR when that is set, else in the home folder
const claudeJson = (home) => path.join(process.env.CLAUDE_CONFIG_DIR || home, ".claude.json");
export function trustClaudeFolder(dir, home = os.homedir()) {
  let key; try { key = fs.realpathSync.native(dir); } catch { return false; }
  if (IS_WIN) key = key.replace(/\\/g, "/");
  return editJson(claudeJson(home), (j) => {
    if (!j || typeof j !== "object" || Array.isArray(j)) return 0;
    if (j.projects !== undefined && (typeof j.projects !== "object" || j.projects === null || Array.isArray(j.projects))) return 0;
    j.projects ||= {};
    const cur = j.projects[key];
    if (cur && typeof cur !== "object") return 0;
    if (cur?.hasTrustDialogAccepted === true) return 0;
    j.projects[key] = { ...(cur || {}), hasTrustDialogAccepted: true };
    return 1;
  }) > 0;
}

/**
 * Claude Code: the project folder(s) named after the session folder, that session's file-history / session-env /
 * todos / debug entries, its lines in history.jsonl and its entries under "projects" in ~/.claude.json.
 */
export function removeClaudeTraces(sessionRoot, home = os.homedir()) {
  const claude = path.join(home, ".claude");
  const out = [];
  const enc = path.resolve(sessionRoot).replace(/[^a-zA-Z0-9]/g, "-"); // how Claude Code names a project folder
  const projects = path.join(claude, "projects");
  const ids = new Set();
  let dirs = []; try { dirs = fs.readdirSync(projects); } catch {}
  for (const d of dirs) {
    if (d !== enc && !d.startsWith(enc + "-session-")) continue; // the agent's folder, or an older per-run session folder
    try { for (const f of fs.readdirSync(path.join(projects, d))) { const m = f.match(/^([0-9a-f-]{36})(\.jsonl)?$/i); if (m) ids.add(m[1]); } } catch {}
    fs.rmSync(path.join(projects, d), { recursive: true, force: true });
    out.push(path.join(projects, d));
  }
  for (const id of ids) {
    for (const sub of ["file-history", "session-env", "todos", "debug"]) {
      let names = []; try { names = fs.readdirSync(path.join(claude, sub)); } catch {}
      for (const n of names) if (n === id || n.startsWith(id)) { fs.rmSync(path.join(claude, sub, n), { recursive: true, force: true }); out.push(path.join(claude, sub, n)); }
    }
  }
  // a folder that only our sessions used is empty now: remove it too (Claude Code makes it again when it needs it)
  if (out.length) for (const sub of ["projects", "file-history", "session-env", "todos", "debug"]) {
    try { const d = path.join(claude, sub); if (!fs.readdirSync(d).length) fs.rmdirSync(d); } catch {}
  }
  const h = filterLines(path.join(claude, "history.jsonl"), (j) => (typeof j.project === "string" && under(j.project, sessionRoot)) || ids.has(j.sessionId));
  if (h) out.push(`${path.join(claude, "history.jsonl")} (${h} line(s))`);
  const c = editJson(claudeJson(home), (j) => {
    let n = 0;
    for (const k of Object.keys(j.projects || {})) if (under(k, sessionRoot)) { delete j.projects[k]; n++; }
    return n;
  });
  if (c) out.push(`${claudeJson(home)} (${c} project entr${c === 1 ? "y" : "ies"})`);
  return out;
}

/** Codex: session files whose recorded working folder is one of our session folders, and their history lines. */
export function removeCodexTraces(sessionRoot, home = os.homedir()) {
  const codex = path.join(process.env.CODEX_HOME || path.join(home, ".codex"));
  const out = [];
  const ids = new Set();
  const walk = (d, depth) => {
    let ents = []; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const f = path.join(d, e.name);
      if (e.isDirectory() && depth < 4) { walk(f, depth + 1); try { if (!fs.readdirSync(f).length && out.some((o) => o.startsWith(f))) fs.rmdirSync(f); } catch {} continue; }
      if (!e.isFile() || !/\.jsonl$/.test(e.name)) continue;
      let first = ""; try { const fd = fs.openSync(f, "r"); const b = Buffer.alloc(65536); const n = fs.readSync(fd, b, 0, b.length, 0); fs.closeSync(fd); first = b.subarray(0, n).toString("utf8").split("\n")[0]; } catch { continue; }
      let meta; try { meta = JSON.parse(first); } catch { continue; }
      const cwd = meta?.payload?.cwd ?? meta?.cwd;
      if (typeof cwd !== "string" || !under(cwd, sessionRoot)) continue;
      const id = meta?.payload?.id ?? meta?.id;
      if (id) ids.add(String(id));
      fs.rmSync(f, { force: true });
      out.push(f);
    }
  };
  walk(path.join(codex, "sessions"), 0);
  if (ids.size) {
    const h = filterLines(path.join(codex, "history.jsonl"), (j) => ids.has(String(j.session_id)));
    if (h) out.push(`${path.join(codex, "history.jsonl")} (${h} line(s))`);
  }
  return out;
}
