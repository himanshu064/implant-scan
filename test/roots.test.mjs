import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { tmp, write, M, pad, node, SRC } from "./helpers.mjs";
import * as lib from "../src/lib.mjs";

const envFor = (home, extra = {}) => ({ HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".implant-scan"), ...extra });
const same = (a, b) => assert.deepEqual([...a].map((x) => path.resolve(x)).sort(), [...b].map((x) => path.resolve(x)).sort());

test("Windows drive list: fixed and USB drives that are ready; never network, CD or empty drives", () => {
  const out = "C:\\|Fixed|True\r\nD:\\|Fixed|True\r\nE:\\|Removable|True\r\nZ:\\|Network|True\r\nF:\\|CDRom|False\r\nG:\\|Removable|False\r\n";
  assert.deepEqual(lib.parseWinDrives(out), ["C:\\", "D:\\", "E:\\"]);
  assert.deepEqual(lib.parseWinDrives(""), []);
});

test("macOS volume list: local, writable volumes in /Volumes only (no network share, installer image or Time Machine)", () => {
  const out = [
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
    "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect, root data)",
    "/dev/disk5s1 on /Volumes/Work SSD (apfs, local, nodev, nosuid, journaled, noowners)",
    "/dev/disk6s1 on /Volumes/Installer (hfs, local, nodev, nosuid, read-only, noowners, quarantine, mounted by u)",
    "//u@nas._smb._tcp.local/share on /Volumes/share (smbfs, nodev, nosuid, mounted by u)",
    "/dev/disk7s2 on /Volumes/.timemachine/abc/2026.backup (apfs, local, nodev, nosuid, read-only, journaled, nobrowse)",
  ].join("\n");
  assert.deepEqual(lib.parseMacMounts(out), ["/Volumes/Work SSD"]);
});

test("Linux mount list: local, writable disks under /media, /mnt and /run/media", () => {
  const out = [
    "/dev/sda1 / ext4 rw,relatime 0 0",
    "/dev/sdb1 /media/u/USB vfat rw,nosuid 0 0",
    "/dev/sdc1 /run/media/u/Disk\\040Two ext4 rw 0 0",
    "nas:/x /mnt/nas nfs4 rw 0 0",
    "/dev/sr0 /media/u/CD iso9660 ro 0 0",
  ].join("\n");
  assert.deepEqual(lib.parseLinuxMounts(out), ["/media/u/USB", "/run/media/u/Disk Two"]);
});

/** Two fake drives: C (holds the home folder and Windows system folders) and D (a data drive). */
function fakeDrives() {
  const base = tmp("drives");
  const C = path.join(base, "C"), D = path.join(base, "D");
  const home = path.join(C, "Users", "me");
  for (const d of ["Windows", "Program Files", "Program Files (x86)", "ProgramData", "$Recycle.Bin", "Users/Public", "Users/me/code", "dev", "Recovery"]) fs.mkdirSync(path.join(C, d), { recursive: true });
  for (const d of ["$RECYCLE.BIN", "System Volume Information", "work", "Backup old"]) fs.mkdirSync(path.join(D, d), { recursive: true });
  return { C, D, home };
}

test("all-drives: home folder + each drive's own folders, minus system folders (any case), no folder twice", () => {
  const { C, D, home } = fakeDrives();
  const roots = lib.driveRoots({ drives: [C, D], home });
  same(roots, [home, path.join(C, "dev"), path.join(D, "work"), path.join(D, "Backup old")]);
  // a repo at the very top of a drive: the whole drive is the root
  fs.mkdirSync(path.join(D, ".git"));
  same(lib.driveRoots({ drives: [C, D], home }), [home, path.join(C, "dev"), D]);
});

test("expandRoots: the all-drives word mixes with folders; folders inside another root are dropped", () => {
  const { C, D, home } = fakeDrives();
  const extra = path.join(D, "work", "client");
  fs.mkdirSync(extra);
  const outside = tmp("outside");
  same(lib.expandRoots(["all-drives", extra, outside], { drives: [C, D], home }), [home, path.join(C, "dev"), path.join(D, "work"), path.join(D, "Backup old"), outside]);
  same(lib.expandRoots([outside, path.join(outside, "x")], { drives: [], home }), [outside]);
  assert.ok(lib.isAllDrives("All-Drives"));
});

test("CLI: --roots all-drives scans every drive (not system folders) and set-roots all-drives is saved as the word", () => {
  const { C, D, home } = fakeDrives();
  write(path.join(D, "work", "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  write(path.join(D, "$RECYCLE.BIN", "S-1", "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const env = envFor(home, { IMPLANT_SCAN_TEST_DRIVES: JSON.stringify([C, D]) });
  const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--yes", "--roots", "all-drives"], { env });
  const json = (r.out.match(/(\S+-all\.json)/) || [])[1];
  assert.ok(json && fs.existsSync(json), r.out + r.err);
  const where = JSON.parse(fs.readFileSync(json, "utf8")).findings.map((f) => f.where);
  assert.ok(where.some((w) => w.startsWith(path.join(D, "work"))), "infected file on drive D found: " + where.join("\n"));
  assert.ok(!where.some((w) => w.includes("$RECYCLE.BIN")), "recycle bin skipped");
  assert.match(r.out, new RegExp(home.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")), "home folder is scanned too");

  const s = node(path.join(SRC, "cli.mjs"), ["set-roots", "all-drives"], { env });
  assert.equal(s.code, 0, s.out + s.err);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(home, ".implant-scan", "config.json"), "utf8")).roots, ["all-drives"]);
  const v = node(path.join(SRC, "cli.mjs"), ["version"], { env });
  assert.match(v.out, /scans\s*:\s*all-drives/);
}, { timeout: 180000 });

test("--login: nothing is asked (no scan-or-skip, no git steps); only \"press any key to close\" at the very end", () => {
  const home = tmp("lhome");
  const root = tmp("linfected");
  write(path.join(root, "app", "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  const r = node(path.join(SRC, "cli.mjs"), ["--login", "--git", "--no-update", "--agent", "none", "--roots", root], { env: envFor(home, { IMPLANT_SCAN_ASSUME_TTY: "1" }), input: "\n" });
  assert.doesNotMatch(r.out, /Start implant scan now\?/, "the boot run asks nothing before the scan");
  assert.match(r.out, /Result:/, r.out + r.err);
  assert.doesNotMatch(r.out, /Run the git steps/);
  assert.doesNotMatch(r.out, /Mark these/);
  assert.match(r.out, /Git: \d+ repo\(s\) found/, "git steps still run");
  // the window waits for a key (or 2 minutes) only once everything is done, so the result can be read
  assert.equal(r.out.match(/Press any key to close/g)?.length, 1, r.out);
  assert.match(r.out.trimEnd().split("\n").pop(), /Press any key to close \(closes by itself in 2 minutes\)/, r.out);
}, { timeout: 180000 });

test("all-drives: loose scripts at the top of a drive are checked too (not videos, page files and so on)", () => {
  const { C, D, home } = fakeDrives();
  const js = write(path.join(D, "d.js"), "console.log(1)\n");
  write(path.join(D, "clip.mp4"), "x");
  write(path.join(C, "pagefile.sys"), "x");
  same(lib.driveRoots({ drives: [C, D], home }), [home, path.join(C, "dev"), path.join(D, "work"), path.join(D, "Backup old"), js]);
});

test("scanner and CLI: a file given as a root is checked (infected loose script at a drive's top)", () => {
  const { C, D, home } = fakeDrives();
  const bad = write(path.join(D, "loose.js"), "console.log(1);" + pad(199) + M.bx + "\n");
  const env = envFor(home, { IMPLANT_SCAN_TEST_DRIVES: JSON.stringify([C, D]) });
  const r = node(path.join(SRC, "cli.mjs"), ["--scan-only", "--no-update", "--yes", "--roots", "all-drives"], { env });
  const json = (r.out.match(/(\S+-all\.json)/) || [])[1];
  assert.ok(json && fs.existsSync(json), r.out + r.err);
  const hit = JSON.parse(fs.readFileSync(json, "utf8")).findings.find((f) => path.resolve(f.where) === path.resolve(bad));
  assert.equal(hit?.severity, "HIGH", r.out);
}, { timeout: 180000 });
