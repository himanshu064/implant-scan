// Removes what the scanner found, without an AI agent and without asking.
//
// - Every file it edits or removes is first copied to the quarantine folder (locked, renamed *.quarantined so it can
//   never run or be picked up by a scan), with a manifest entry: nothing is lost, everything can be put back.
// - It only acts where the fix is mechanical and safe (code after a long run of spaces, `node init` npm hooks,
//   auto-run tasks that start a fake font, fake fonts/images, payload-only files, git hooks, the hidden runner).
//   Everything else is left as it is and listed for a manual check, with what to do.
// - It never runs git: it never stages, commits or pushes. It lists the repos whose files it changed.
import fs from "node:fs";
import path from "node:path";
import { IS_WIN, HERE, homeDir, p, readJson, writeJson, sha256, runProg } from "./lib.mjs";

// Same shapes as the scanner. Written so this file's own text never matches them (see CLAUDE.md rule 3).
const CODE_START = String.raw`(?:var |let |const |function[\s(]|\(function|\(async|!function|global[.[]|eval\(|require\(|module\.|;)`;
const PAD_CODE_CUT = new RegExp(String.raw` {100,}${CODE_START}[^\r\n]*`, "g"); // the spaces and the code after them, to the end of the line
const PAD_LOOSE_CUT = / {200,}\S[^\r\n]*/g;
// background node (the malware's launcher). The Gradle task name is NOT here: a script that only names it may be the user's.
const BG_NODE = new RegExp([String.raw`nohup\s+nod[e]\b`, String.raw`Start-Process\s+(-FilePath\s+)?['"]?nod[e]`].join("|"));
const INIT = String.raw`node\s+(?:\.\/)?init(?:\.js)?`;
const NODE_INIT_PREFIX = new RegExp(String.raw`\b${INIT}\s*(?:&&|;|\|\|)\s*`, "g"); // the step at the start of a script
const NODE_INIT_SUFFIX = new RegExp(String.raw`\s*(?:&&|;|\|\|)\s*${INIT}\s*$`); // the step at the end of a script
const NODE_INIT_ONLY = new RegExp(String.raw`^\s*${INIT}\s*$`);
const NODE_NON_JS = /\bnode\s+\S*\.(woff2?|ttf|otf|eot|png|jpe?g|gif|ico|webp|svg|css|txt|md|json)\b/i;
const DOWNLOADS = /curl|wget|iwr|Invoke-WebRequest|\|\s*(sh|bash|node)|powershell/i;

// Findings whose `where` is a file or folder the cleaner may change. Everything else (processes, start-up entries,
// fetched commits, apps, settings...) is only listed, with what to do.
const FILE_FIXES = new Set(["implant-file", "fake-asset", "git-hook", "infected-file", "build-hook", "package-script", "vscode-autorun-task"]);

/** What to do by hand, per kind of finding the cleaner does not fix itself. */
function manualHint(f) {
  const pid = (String(f.where).match(/^PID (\d+)/) || [])[1];
  switch (f.category) {
    case "process": return `stop it: ${IS_WIN ? `taskkill /F /PID ${pid}` : `kill ${pid}`}, then disconnect from the network and revoke your GitHub keys and tokens from another device`;
    case "network": return `stop that process (${IS_WIN ? `taskkill /F /PID ${pid}` : `kill ${pid}`}) and disconnect from the network`;
    case "autostart": case "scheduled-task": return "remove this start-up entry if you did not add it";
    case "trojanized-app": return "quit the app, delete it and reinstall it from the official website";
    case "editor-setting": return 'set "task.allowAutomaticTasks": "off" in this settings file';
    case "git-config": return "remove core.fsmonitor from this repo's .git/config if you did not set it";
    case "gitignore": return "check the repo for other signs of this malware; the line itself is harmless";
    case "new-commit": case "new-commit-unchecked": return "do not pull or run this commit; tell the repo owner";
    case "build-hook": return "remove the task that starts node in the background, and its dependsOn line";
    case "package-script": return "remove the script that starts the malware";
    default: return "open the file and check it: if it is malicious, remove that code; if it is yours, run `implant-scan allow <file>`";
  }
}

/** Lock a quarantined copy: read-only for this user only (files), unreadable (POSIX folders: no scan walks into it). */
function lock(target, isDir) {
  if (IS_WIN) runProg("icacls", [target, ...(isDir ? ["/T"] : []), "/inheritance:r", "/grant:r", `${process.env.USERNAME || "%USERNAME%"}:(R)`], { timeout: 60000 });
  else { try { fs.chmodSync(target, isDir ? 0o000 : 0o400); } catch {} }
}

const inside = (child, parent) => { const r = path.relative(path.resolve(parent), path.resolve(child)); return r === "" || (!r.startsWith("..") && !path.isAbsolute(r)); };

/** The git repo a path belongs to (the folder holding .git), or null. Files inside .git itself are not committed. */
export function repoOf(file) {
  if (path.resolve(file).split(path.sep).includes(".git")) return null;
  let dir = path.dirname(path.resolve(file));
  for (;;) {
    if (fs.existsSync(path.join(dir, ".git"))) return dir;
    const up = path.dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
}

/**
 * The quarantine. keep(file, reason, { move } | { write }) copies the original in first, then removes the original
 * (move) or writes the new text (write). The manifest gets an entry only for what really happened: if removing
 * or writing fails, the copy is kept and recorded as "copy only", and the error is passed on.
 */
export function makeQuarantine(base = p("quarantine")) {
  const day = new Date().toISOString().slice(0, 10);
  const dir = path.join(base, day);
  const manifestFile = path.join(dir, "manifest.json");
  let n = 0;
  const record = (entry) => { const list = readJson(manifestFile, []); list.push(entry); writeJson(manifestFile, list); };
  return function keep(file, reason, { move = false, write = null } = {}) {
    fs.mkdirSync(dir, { recursive: true });
    const st = fs.lstatSync(file);
    const copy = path.join(dir, `${Date.now()}-${++n}-${path.basename(file)}.quarantined`);
    fs.cpSync(file, copy, { recursive: true, verbatimSymlinks: true });
    const entry = { original: path.resolve(file), copy, sha256: st.isFile() ? sha256(fs.readFileSync(copy)) : null, reason, action: move ? "removed" : "edited", time: new Date().toISOString() };
    try {
      if (move) fs.rmSync(file, { recursive: true });
      else if (write != null) writeText(file, write);
    } catch (e) {
      record({ ...entry, action: `copy only (${move ? "removing" : "editing"} failed: ${e.code || e.message})` });
      lock(copy, st.isDirectory());
      throw e;
    }
    lock(copy, st.isDirectory());
    record(entry);
    return entry;
  };
}

/** Read a text file only if writing it back as UTF-8 gives the same bytes (so an edit cannot corrupt it). */
function readText(file) {
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.size > 8 << 20) return null;
  const buf = fs.readFileSync(file);
  const txt = buf.toString("utf8");
  return Buffer.from(txt, "utf8").equals(buf) ? txt : null;
}
function writeText(file, txt) {
  const mode = fs.statSync(file).mode;
  fs.writeFileSync(file, txt);
  try { fs.chmodSync(file, mode); } catch {}
}
const indentOf = (txt) => ((txt.match(/\n([ \t]+)"/) || [])[1] || 2);
function jsonLike(original, obj) {
  const eol = original.includes("\r\n") ? "\r\n" : "\n";
  let out = JSON.stringify(obj, null, indentOf(original));
  if (eol === "\r\n") out = out.replace(/\n/g, "\r\n");
  return out + (/\r?\n$/.test(original) ? eol : "");
}

/** Fix one finding. Returns { action: "removed"|"cleaned", what, path? } or { manual: why }. */
function fixOne(f, keep) {
  if (!FILE_FIXES.has(f.category)) return { manual: manualHint(f) };
  const file = f.where;
  if (!file || !path.isAbsolute(file)) return { manual: manualHint(f) };
  let st; try { st = fs.lstatSync(file); } catch { return { manual: "the file is not there any more: check where it went" }; }
  if (st.isSymbolicLink()) return { manual: "it is a symbolic link: check where it points" };
  const name = path.basename(file).toLowerCase();
  const reason = `${f.category}: ${f.detail}`;
  const removeIt = (what) => { keep(file, reason, { move: true }); return { action: "removed", what }; };

  switch (f.category) {
    case "implant-file":
      if (name === "package.json" && path.basename(path.dirname(file)) === ".node_modules") {
        keep(path.dirname(file), reason, { move: true });
        return { action: "removed", what: "hidden implant folder (moved to quarantine)", path: path.dirname(file) };
      }
      return removeIt("implant file (moved to quarantine)");
    case "fake-asset": return removeIt("JavaScript disguised as a font/image (moved to quarantine)");
    case "git-hook": return removeIt("git hook that runs hidden code (moved to quarantine)");
    case "infected-file": {
      const payloadOnly = /^File without extension/.test(f.detail) || name === "init" || name === "init.js";
      if (payloadOnly) return removeIt("payload-only file (moved to quarantine)");
      if (!/spaces/.test(f.detail)) return { manual: manualHint(f) };
      return stripPadding(file, f, keep);
    }
    case "build-hook": {
      const txt = readText(file);
      if (txt != null && txt.replace(PAD_CODE_CUT, "") !== txt) return stripPadding(file, f, keep);
      return { manual: manualHint(f) };
    }
    case "package-script": return fixPackage(file, f, keep);
    case "vscode-autorun-task":
      if (f.severity !== "HIGH") return { manual: "a task runs when the folder is opened: remove it if you did not add it" };
      return fixTasks(file, f, keep);
    default: return { manual: manualHint(f) };
  }
}

function stripPadding(file, f, keep) {
  const txt = readText(file);
  if (txt == null) return { manual: "not a plain UTF-8 text file: check it by hand" };
  const out = txt.replace(PAD_CODE_CUT, "").replace(PAD_LOOSE_CUT, "");
  if (out === txt) return { manual: manualHint(f) };
  const reason = `${f.category}: ${f.detail}`;
  if (!out.trim()) { keep(file, reason, { move: true }); return { action: "removed", what: "file held only hidden code (moved to quarantine)" }; }
  keep(file, reason, { write: out });
  return { action: "cleaned", what: "removed the code hidden after a long run of spaces" };
}

function fixPackage(file, f, keep) {
  const txt = readText(file);
  let j; try { j = JSON.parse(txt); } catch { return { manual: "package.json is not plain JSON: check its scripts by hand" }; }
  if (!j || typeof j.scripts !== "object" || !j.scripts) return { manual: manualHint(f) };
  const done = [];
  for (const [k, v] of Object.entries(j.scripts)) {
    if (typeof v !== "string") continue;
    if (NODE_INIT_ONLY.test(v) || BG_NODE.test(v) || (/^(pre|post)?install$/.test(k) && NODE_NON_JS.test(v))) { delete j.scripts[k]; done.push(`removed script "${k}"`); continue; }
    const nv = v.replace(NODE_INIT_PREFIX, "").replace(NODE_INIT_SUFFIX, "");
    if (nv !== v) { j.scripts[k] = nv; done.push(`"${k}": removed the \`node init\` step`); }
  }
  if (!done.length) return { manual: manualHint(f) };
  keep(file, `${f.category}: ${f.detail}`, { write: jsonLike(txt, j) });
  return { action: "cleaned", what: done.join(", ") };
}

/** An auto-run task that is malicious by itself: hidden, or it runs a fake asset / downloads code. */
function badTask(t) {
  if (!t || typeof t !== "object" || t.runOptions?.runOn !== "folderOpen") return false;
  const cmd = [t.command, ...(Array.isArray(t.args) ? t.args : []), t.windows?.command, t.osx?.command, t.linux?.command].filter((x) => typeof x === "string").join(" ");
  return t.hide === true || t.presentation?.reveal === "never" || NODE_NON_JS.test(cmd) || DOWNLOADS.test(cmd);
}
function fixTasks(file, f, keep) {
  const txt = readText(file);
  let j; try { j = JSON.parse(txt); } catch { return { manual: "the file has comments or is not plain JSON: remove the task with \"runOn\": \"folderOpen\" by hand" }; }
  if (!j || typeof j !== "object") return { manual: manualHint(f) };
  let changed = false;
  if (Array.isArray(j.tasks)) { const left = j.tasks.filter((t) => !badTask(t)); changed = left.length !== j.tasks.length; j.tasks = left; }
  else if (badTask(j.tasks)) { delete j.tasks; changed = true; }
  if (!changed) return { manual: "a task runs when the folder is opened: remove it if you did not add it" };
  const reason = `${f.category}: ${f.detail}`;
  const empty = Object.keys(j).every((k) => k === "version" || (k === "tasks" && Array.isArray(j.tasks) && !j.tasks.length));
  if (empty) { keep(file, reason, { move: true }); return { action: "removed", what: "file held only the auto-run task (moved to quarantine)" }; }
  keep(file, reason, { write: jsonLike(txt, j) });
  return { action: "cleaned", what: "removed the hidden task that runs when the folder is opened" };
}

/**
 * Clean up a list of findings. Returns { fixed: [{ finding, path, action, what, repo }], manual: [{ finding, why }], quarantine }.
 * A finding inside something already moved to quarantine counts as fixed. The tool's own folders are never touched.
 */
export function cleanFindings(findings, { quarantine = p("quarantine") } = {}) {
  const keep = makeQuarantine(quarantine);
  const fixed = [], manual = [];
  const movedAway = [];
  const own = [quarantine, homeDir(), HERE];
  for (const f of findings) {
    if (f.severity === "INFO") continue;
    const where = typeof f.where === "string" && path.isAbsolute(f.where) && FILE_FIXES.has(f.category) ? path.resolve(f.where) : null;
    if (where && own.some((d) => inside(where, d))) { manual.push({ finding: f, why: "it is inside implant-scan's own folder (quarantine or install): not changed" }); continue; }
    if (where && movedAway.some((d) => inside(where, d))) { fixed.push({ finding: f, path: f.where, action: "removed", what: "moved to quarantine with its folder", repo: repoOf(f.where) }); continue; }
    let r;
    try { r = fixOne(f, keep); } catch (e) { r = { manual: `could not change it (${e.code || e.message}): check it by hand` }; }
    if (r.manual) { manual.push({ finding: f, why: r.manual }); continue; }
    const p2 = r.path || f.where;
    if (r.action === "removed") movedAway.push(path.resolve(p2));
    fixed.push({ finding: f, path: p2, action: r.action, what: r.what, repo: repoOf(p2) });
  }
  return { fixed, manual, quarantine: path.join(quarantine, new Date().toISOString().slice(0, 10)) };
}

/** Repos with changed files: [{ repo, files: [relative paths, "/"-separated] }], plus the changed paths outside any repo. */
export function reposToCommit(fixed) {
  const by = new Map(), outside = [];
  for (const x of fixed) {
    if (!x.repo) { outside.push(x); continue; }
    if (!by.has(x.repo)) by.set(x.repo, new Set());
    by.get(x.repo).add(path.relative(x.repo, x.path).split(path.sep).join("/"));
  }
  return { repos: [...by].map(([repo, files]) => ({ repo, files: [...files].sort() })), outside };
}

/** Quote for pasting into PowerShell (Windows) or sh: single quotes are literal in both. null if it has control characters. */
export function shellQuote(s, win = IS_WIN) {
  const str = String(s);
  if (/[\x00-\x1f\x7f]/.test(str)) return null;
  return win ? `'${str.replace(/['‘’‚‛]/g, "$&$&")}'` : `'${str.replace(/'/g, `'\\''`)}'`;
}
