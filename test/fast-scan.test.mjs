// The quick scan (--cache): unchanged clean files are not read again. It must never hide an infection.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { tmp, write, M, pad, node, SRC } from "./helpers.mjs";

/** Run the scanner on root with a cache; returns findings inside root and the stats line. */
function scanC(root, cache, extra = [], scanner = path.join(SRC, "implant-scan.mjs")) {
  const base = path.join(tmp("fsrep"), "r");
  const r = node(scanner, [root, "--quiet", "--stats", "--report", base, "--cache", cache, ...extra]);
  const rep = JSON.parse(fs.readFileSync(base + ".json", "utf8"));
  const txt = fs.readFileSync(base + ".txt", "utf8");
  const reads = Number((r.err.match(/\[stats\] [\d.]+s\s+dirs \d+\s+entries \d+\s+read (\d+) files/) || [])[1]);
  return { inside: rep.findings.filter((f) => f.where.startsWith(root)), reads, txt, err: r.err };
}
function project() {
  const root = tmp("fsroot");
  for (let i = 0; i < 30; i++) write(path.join(root, "app", "src", `m${i}.js`), `export const v${i} = ${i};\n`);
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = { content: [] };\n");
  write(path.join(root, "app", "package.json"), JSON.stringify({ scripts: { dev: "next dev" } }, null, 2));
  return { root, cache: path.join(tmp("fscache"), "scan-cache.json") };
}

test("quick scan: unchanged clean files are not read again; the report says it was a quick scan", () => {
  const { root, cache } = project();
  const first = scanC(root, cache);
  assert.ok(first.reads >= 32, first.err);
  assert.match(first.txt, /Full scan: every file read \(first scan\)/);
  const second = scanC(root, cache);
  assert.equal(second.reads, 0, "nothing read the second time: " + second.err);
  assert.match(second.txt, /Quick scan: \d+ files unchanged/);
  assert.deepEqual(second.inside, []);
});

test("quick scan: a cached clean file that gets infected is found (normal write)", () => {
  const { root, cache } = project();
  scanC(root, cache);
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = { content: [] };" + pad(199) + M.bx + "\n");
  const r = scanC(root, cache);
  assert.ok(r.inside.some((f) => f.where.endsWith("tailwind.config.js") && f.severity === "HIGH"), JSON.stringify(r.inside));
  assert.equal(r.reads, 1, "only the changed file was read");
});

test("quick scan: an infection that keeps the same size AND puts the modified time back is still found (change time)", () => {
  const { root, cache } = project();
  const f = path.join(root, "app", "src", "m7.js");
  const clean = "x".repeat(260) + "\n";
  write(f, clean);
  const old = fs.statSync(f);
  scanC(root, cache);
  const bad = "x;" + pad(200) + M.bx; // same length as the clean text
  const infected = (bad + "y".repeat(clean.length - 1 - bad.length)).slice(0, clean.length - 1) + "\n";
  assert.equal(infected.length, clean.length);
  // attacker restores the modified time EXACTLY (Windows: 100 ns ticks via PowerShell; elsewhere touch -r)
  const ref = f + ".ref";
  if (process.platform === "win32") {
    const ticks = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `(Get-Item -LiteralPath '${f}').LastWriteTimeUtc.Ticks`], { encoding: "utf8" }).stdout.trim();
    fs.writeFileSync(f, infected);
    const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", `(Get-Item -LiteralPath '${f}').LastWriteTimeUtc = [datetime]::new([long]${ticks}, 'Utc')`], { encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
  } else {
    fs.copyFileSync(f, ref); spawnSync("touch", ["-r", f, ref]);
    fs.writeFileSync(f, infected);
    spawnSync("touch", ["-r", ref, f]); fs.rmSync(ref);
  }
  assert.equal(fs.statSync(f).mtimeMs, old.mtimeMs, "modified time restored exactly");
  assert.equal(fs.statSync(f).size, old.size);
  const r = scanC(root, cache);
  assert.ok(r.inside.some((x) => x.where === f && x.severity === "HIGH"), "found although size and mtime are unchanged: " + JSON.stringify(r.inside));
});

test("quick scan: a file with a finding is never cached (reported every time); new files are read", () => {
  const { root, cache } = project();
  write(path.join(root, "app", "postcss.config.mjs"), "export default {};" + pad(150) + M.loaderTag + "\n");
  const a = scanC(root, cache);
  const b = scanC(root, cache);
  for (const r of [a, b]) assert.ok(r.inside.some((f) => f.where.endsWith("postcss.config.mjs")), JSON.stringify(r.inside));
  assert.equal(b.reads, 1, "the infected file is read again, the clean ones are not");
  write(path.join(root, "app", "src", "new.js"), "export const n = 1;" + pad(150) + "(function(){ return 2 })();\n");
  const c = scanC(root, cache);
  assert.ok(c.inside.some((f) => f.where.endsWith("new.js")), "a new file is read and checked");
});

test("quick scan: the cache is dropped when the scanner changes, after 7 days, and with --full", () => {
  const { root, cache } = project();
  scanC(root, cache);
  // --full
  const full = scanC(root, cache, ["--full"]);
  assert.ok(full.reads >= 32 && /Full scan: every file read \(full scan asked for\)/.test(full.txt), full.err);
  // 7 days old
  const c = JSON.parse(fs.readFileSync(cache, "utf8"));
  c.created = Date.now() - 8 * 24 * 3600 * 1000;
  fs.writeFileSync(cache, JSON.stringify(c));
  const week = scanC(root, cache);
  assert.ok(week.reads >= 32 && /weekly full scan/.test(week.txt), week.err);
  // scanner changed (new patterns): a copy of the scanner with one more line
  const dir = tmp("fsscanner");
  const copy = path.join(dir, "implant-scan.mjs");
  fs.writeFileSync(copy, fs.readFileSync(path.join(SRC, "implant-scan.mjs"), "utf8") + "\n// changed\n");
  const changed = scanC(root, cache, [], copy);
  assert.ok(changed.reads >= 32 && /scanner changed/.test(changed.txt), changed.err);
});

test("quick scan: a broken or hostile cache file falls back to a full scan", () => {
  const { root, cache } = project();
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  fs.mkdirSync(path.dirname(cache), { recursive: true });
  fs.writeFileSync(cache, "{ not json");
  const r = scanC(root, cache);
  assert.ok(r.inside.some((f) => f.where.endsWith("tailwind.config.js")), JSON.stringify(r.inside));
});

test("CLI: the second run is a quick scan, --full reads everything again", () => {
  const { root } = project();
  const home = tmp("fshome");
  const env = { HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is") };
  const run = (extra = []) => {
    const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--yes", "--roots", root, ...extra], { env });
    const txt = (r.out.match(/(\S+)-all\.json/) || [])[1];
    assert.ok(txt, r.out + r.err);
    return fs.readFileSync(txt + ".txt", "utf8");
  };
  assert.match(run(), /Full scan: every file read \(first scan\)/);
  assert.match(run(), /Quick scan: \d+ files unchanged/);
  assert.match(run(["--full"]), /Full scan: every file read \(full scan asked for\)/);
}, { timeout: 180000 });
