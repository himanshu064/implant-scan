#!/usr/bin/env node
// Installs implant-scan from this (unzipped release) folder:  node install.mjs
//   --yes          no questions (sets up the log-in item unless --no-login)
//   --no-login     don't set up "scan or skip" at log-in
//   --dev          allow installing an unsigned development copy (from src/)
//   --no-path      don't add the command folder to the user PATH (Windows: the registry is not redirected by a
//                  fake HOME/LOCALAPPDATA, so tests must pass this or they edit the real user PATH)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { IS_WIN, HERE, RELEASE_FILES, homeDir, p, readJson, loadConfig, saveConfig, writeJson, mkdirTracked, sha256File, keyFingerprint, verifyFolder, which, runProg, red, green, yellow, dim, bold, say, askKey } from "./lib.mjs";

const args = new Set(process.argv.slice(2));
const interactive = Boolean(process.stdin.isTTY) && !args.has("--yes");

async function main() {
  const dest = homeDir();
  if (path.resolve(dest) === path.resolve(HERE)) throw new Error("Run install.mjs from the unzipped release folder, not from the installed copy.");
  const pubFile = path.join(HERE, "public-key.pem");
  const pub = fs.existsSync(pubFile) ? fs.readFileSync(pubFile, "utf8") : null;
  let files;
  let manifest = null;
  if (fs.existsSync(path.join(HERE, "manifest.json"))) {
    const v = verifyFolder(HERE, pub);
    if (!v.ok) throw new Error(`This download does NOT match its signature: ${v.problems.join("; ")}. Do not install it.`);
    manifest = v.manifest;
    files = [...Object.keys(manifest.files), "manifest.json", "manifest.json.sig"];
    say(green(`Signature OK: implant-scan ${manifest.version}, release key ${keyFingerprint(pub)}`));
    say(dim("Compare that key fingerprint with the one in the project's README before trusting it."));
  } else {
    if (!args.has("--dev")) throw new Error("No manifest.json here: this is not a signed release. Use --dev only for a development copy.");
    files = RELEASE_FILES.filter((f) => fs.existsSync(path.join(HERE, f)));
    say(yellow("Installing an UNSIGNED development copy (--dev): integrity checks and updates stay off."));
  }

  // Copy by writing fresh files: drops the macOS "downloaded" flag and the Windows Mark-of-the-Web stream
  fs.mkdirSync(dest, { recursive: true });
  for (const name of ["manifest.json", "manifest.json.sig"]) if (!files.includes(name)) fs.rmSync(path.join(dest, name), { force: true });
  for (const f of files) fs.writeFileSync(path.join(dest, f), fs.readFileSync(path.join(HERE, f)));
  if (!manifest) {
    // keep the user's own entries (`implant-scan allow`); replace only the previous dev install's
    const old = (readJson(path.join(dest, "allowlist.json"), { sha256: [] }).sha256 || []).filter((e) => !(e && e.reason === "implant-scan dev install"));
    writeJson(path.join(dest, "allowlist.json"), { sha256: [...old, ...files.map((f) => ({ sha256: sha256File(path.join(dest, f)), path: path.join(dest, f), reason: "implant-scan dev install" }))] });
  }

  // Absolute paths: the log-in item runs with a minimal PATH, where nvm's node or ~/.local/bin are missing
  const cfg = loadConfig();
  cfg.nodePath = process.execPath;
  cfg.agents = {};
  for (const n of ["claude", "codex", "agy"]) { const b = which(n); if (b) cfg.agents[n] = b; }
  cfg.installedAt = new Date().toISOString();
  cfg.version = manifest?.version || "dev";
  saveConfig(cfg);

  // The `implant-scan` command
  let shim;
  if (IS_WIN) {
    const bin = path.join(dest, "bin");
    fs.mkdirSync(bin, { recursive: true });
    shim = path.join(bin, "implant-scan.cmd");
    fs.writeFileSync(shim, `@echo off\r\n"${process.execPath}" "${path.join(dest, "cli.mjs")}" %*\r\n`);
    // Read the raw (unexpanded) user Path from the registry so %VAR% entries stay as they are; it may be empty.
    const ps = "$b=$env:IS_BIN; $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true); $u=[string]$k.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); if (-not (($u -split ';') -contains $b)) { $n=(($u.TrimEnd(';')) + ';' + $b).TrimStart(';'); $k.SetValue('Path',$n,[Microsoft.Win32.RegistryValueKind]::ExpandString); 'added' } else { 'present' }";
    const r = args.has("--no-path") ? null : runProg("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", ps], { env: { ...process.env, IS_BIN: bin }, timeout: 30000 });
    if (!r) say(dim(`PATH not changed (--no-path). Command: ${shim}`));
    else if (r.code !== 0) say(yellow(`Could not add ${bin} to your PATH: add it yourself, or run ${shim} directly.`));
    else say(r.stdout.includes("added") ? dim(`Added ${bin} to your user PATH (open a new terminal to use it).`) : dim(`${bin} is on your PATH.`));
  } else {
    const bin = path.join(os.homedir(), ".local", "bin");
    mkdirTracked(bin, cfg);
    saveConfig(cfg);
    shim = path.join(bin, "implant-scan");
    fs.writeFileSync(shim, `#!/bin/sh\nexec "${process.execPath}" "${path.join(dest, "cli.mjs")}" "$@"\n`, { mode: 0o755 });
    if (!(process.env.PATH || "").split(path.delimiter).includes(bin)) say(yellow(`Add ${bin} to your PATH to use the \`implant-scan\` command (e.g. in ~/.zshrc: export PATH="$HOME/.local/bin:$PATH").`));
  }
  say(green(`Installed implant-scan ${cfg.version} in ${dest}`));
  say(dim(`Command: ${shim}`));
  say(dim(`Agents found: ${Object.keys(cfg.agents).join(", ") || "none (you'll get the report and manual steps)"}`));

  // Log-in item
  let want = !args.has("--no-login");
  if (want && interactive) want = (await askKey(`\nSet up "scan or skip" at every log-in? [Y/n] `)).toLowerCase() !== "n";
  if (want) {
    const r = runProg(process.execPath, [path.join(dest, "cli.mjs"), "install-login"], { inherit: true });
    if (r.code !== 0) say(red("Could not set up the log-in item; run `implant-scan install-login` later."));
  } else say(dim("Skipped. Any time: implant-scan install-login"));
  say(`\nRun it now: ${bold("implant-scan")}`);
  say(dim("To remove it later: implant-scan uninstall"));
}

main().catch((e) => { console.error(red(e.message || e)); process.exit(1); });
