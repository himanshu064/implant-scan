// The log-in window must not close by itself after 10 s: it waits for a key, and only closes on its own after 2 minutes.
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { spawn } from "node:child_process";
import { pathToFileURL } from "node:url";
import { tmp, write, M, pad, node, SRC, IS_MAC, IS_WIN } from "./helpers.mjs";

const envFor = (home, extra = {}) => ({ HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".implant-scan"), ...extra });

test("--login, all clear: asks for a key to close (2-minute fallback), no 10-second auto-close", () => {
  const home = tmp("lclose");
  const t0 = Date.now();
  const r = node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", tmp("empty")], { env: envFor(home), input: "\n\n" });
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.out, /All clear/);
  assert.match(r.out, /Press any key to close \(closes by itself in 2 minutes\)/);
  assert.doesNotMatch(r.out, /Closing in 10 s/);
  assert.ok(Date.now() - t0 < 60000, "a key closes it at once, no fixed wait");
}, { timeout: 120000 });

test("--login, findings left: asks for a key to close (2-minute fallback), no 10-second auto-close", () => {
  const home = tmp("lclose2");
  const root = tmp("lcinf");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const r = node(path.join(SRC, "cli.mjs"), ["--login", "--no-update", "--scan-only", "--agent", "none", "--roots", root], { env: envFor(home), input: "\n\n" });
  assert.equal(r.code, 2, r.out + r.err);
  assert.match(r.out, /new finding/);
  assert.match(r.out, /Press any key to close \(closes by itself in 2 minutes\)/);
  assert.doesNotMatch(r.out, /Closing in 10 s/);
}, { timeout: 120000 });

// askKey in a real terminal (a pseudo-terminal from `script`): it waits for a key, and gives up only after timeoutMs.
function inTerminal(timeoutMs, sendKeyAfterMs) {
  const runner = write(path.join(tmp("askrun"), "run.mjs"),
    `import { askKey } from ${JSON.stringify(pathToFileURL(path.join(SRC, "lib.mjs")).href)};\n` +
    `const t0 = Date.now(); const k = await askKey("?", { timeoutMs: ${timeoutMs} });\n` +
    `console.log("RESULT " + JSON.stringify({ key: k, ms: Date.now() - t0 }));\n`);
  const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
  const scr = IS_MAC ? `script -q /dev/null ${q(process.execPath)} ${q(runner)}` : `script -qec ${q(`${q(process.execPath)} ${q(runner)}`)} /dev/null`;
  // `script` needs a real pipe as input (Node's "pipe" is a socket on macOS). The sleeps keep that pipe open, so no
  // EOF (which `script` passes on as ^D, i.e. a key press) reaches the program before the test is over.
  const feed = sendKeyAfterMs == null ? `sleep ${Math.ceil(timeoutMs / 1000) + 2}` : `(sleep ${sendKeyAfterMs / 1000}; printf x; sleep 3)`;
  return new Promise((resolve) => {
    // its own process group, so a hung run can be killed whole (sh, sleep, script and node), not leave orphans behind
    const c = spawn("/bin/sh", ["-c", `${feed} | ${scr}`], { stdio: ["ignore", "pipe", "pipe"], detached: true });
    let out = "", done = false;
    c.stdout.on("data", (d) => { out += d; });
    c.stderr.on("data", (d) => { out += d; });
    const finish = (extra) => {
      if (done) return; done = true; clearTimeout(kill);
      try { process.kill(-c.pid, "SIGKILL"); } catch {}
      c.stdout.destroy(); c.stderr.destroy();
      const m = out.match(/RESULT (\{.*\})/);
      resolve(m ? JSON.parse(m[1]) : { out, ...extra });
    };
    const kill = setTimeout(() => finish({ hung: "no answer within 30 s" }), 30000);
    c.on("exit", () => finish());
  });
}

test("askKey in a terminal: no key -> gives up after timeoutMs (returns null)", { skip: IS_WIN }, async () => {
  const r = await inTerminal(1500, null);
  assert.equal(r.key, null, JSON.stringify(r));
  assert.ok(r.ms >= 1400 && r.ms < 10000, JSON.stringify(r));
});

test("askKey in a terminal: a key before the timeout closes it at once", { skip: IS_WIN }, async () => {
  const r = await inTerminal(20000, 500);
  assert.equal(r.key, "x", JSON.stringify(r));
  assert.ok(r.ms < 10000, JSON.stringify(r));
});
