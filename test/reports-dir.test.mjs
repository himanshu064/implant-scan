// The full report goes to Desktop/implant-scan-reports (created if missing), on macOS and Windows.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { SRC, M, pad, tmp, write, node } from "./helpers.mjs";

function cli(home, root) {
  return node(path.join(SRC, "cli.mjs"), ["--scan-only", "--yes", "--no-update", "--roots", root], {
    env: { HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".is") },
  });
}
const reportFiles = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir).sort() : []);

test("report is saved in Desktop/implant-scan-reports, creating Desktop and the folder when missing", () => {
  const home = tmp("rdhome");
  const root = tmp("rdroot");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const dir = path.join(home, "Desktop", "implant-scan-reports");
  assert.ok(!fs.existsSync(path.join(home, "Desktop")), "test needs a home with no Desktop");
  const r = cli(home, root);
  const files = reportFiles(dir);
  assert.ok(files.some((f) => f.endsWith("-all.json")), "combined report missing in " + dir + ": " + files.join(", ") + "\n" + r.out + r.err);
  assert.ok(files.some((f) => f.endsWith(".txt")), "text report missing: " + files.join(", "));
  assert.ok(r.out.includes(dir), "the printed report path must point at the Desktop folder:\n" + r.out);
  assert.ok(!fs.existsSync(path.join(home, ".is", "reports")), "no reports left in the install folder any more");
});

test("Windows OneDrive Desktop is used when it exists", () => {
  const home = tmp("rdone");
  const root = tmp("rdroot2");
  fs.mkdirSync(path.join(home, "OneDrive", "Desktop"), { recursive: true });
  cli(home, root);
  assert.ok(reportFiles(path.join(home, "OneDrive", "Desktop", "implant-scan-reports")).some((f) => f.endsWith("-all.json")));
  assert.ok(!fs.existsSync(path.join(home, "Desktop")), "plain Desktop must not be created when the OneDrive one exists");
});

test("scanning the Desktop does not flag implant-scan's own reports", () => {
  const home = tmp("rdself");
  const root = tmp("rdroot3");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  cli(home, root); // first run writes a report that names the finding
  const desk = path.join(home, "Desktop");
  cli(home, desk); // second run scans the Desktop itself
  const dir = path.join(desk, "implant-scan-reports");
  const last = reportFiles(dir).filter((f) => f.endsWith("-all.json")).at(-1);
  const rep = JSON.parse(fs.readFileSync(path.join(dir, last), "utf8"));
  const own = rep.findings.filter((f) => String(f.where).startsWith(dir));
  assert.deepEqual(own, [], "own report files were flagged: " + JSON.stringify(own));
});

test("Windows: the Desktop location comes from the registry (OneDrive for work, redirected Desktop)", async () => {
  const { desktopFromRegistry } = await import(new URL("../src/lib.mjs", import.meta.url));
  const env = { USERPROFILE: "C:\\Users\\hp" };
  const out = (type, val) => `\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\r\n    Desktop    ${type}    ${val}\r\n\r\n`;
  assert.equal(desktopFromRegistry(out("REG_EXPAND_SZ", "%USERPROFILE%\\OneDrive - Contoso\\Desktop"), env), "C:\\Users\\hp\\OneDrive - Contoso\\Desktop");
  assert.equal(desktopFromRegistry(out("REG_SZ", "C:\\Users\\hp\\OneDrive\\Desktop"), env), "C:\\Users\\hp\\OneDrive\\Desktop");
  assert.equal(desktopFromRegistry(out("REG_EXPAND_SZ", "%userprofile%\\Desktop"), env), "C:\\Users\\hp\\Desktop", "variable names are not case-sensitive on Windows");
  assert.equal(desktopFromRegistry(out("REG_EXPAND_SZ", "%NOPE%\\Desktop"), env), null, "an unknown variable gives no answer");
  assert.equal(desktopFromRegistry("ERROR: The system was unable to find the specified registry key or value.", env), null);
  assert.equal(desktopFromRegistry("", env), null);
});

test("the scanner run on its own (no --report) also saves into Desktop/implant-scan-reports", () => {
  const home = tmp("rdscan");
  node(path.join(SRC, "implant-scan.mjs"), [tmp("rdempty"), "--quiet"], { env: { HOME: home, USERPROFILE: home } });
  const files = reportFiles(path.join(home, "Desktop", "implant-scan-reports"));
  assert.ok(files.some((f) => /^implant-scan-report-.+\.json$/.test(f)), "report missing: " + files.join(", "));
});
