# implant-scan

Finds and removes a Node.js implant / repo-poisoning malware family. Run it by hand, or let it
**scan every time you log in** (Esc stops it). macOS and Windows (Linux: basic support). No dependencies, no account,
no login. **Nothing leaves your machine** except `git fetch` (only with `--git`) and the update check against this repo's GitHub Releases.
If you let an AI agent help with the clean-up (below), that agent sends what it reads (the report, flagged files) to
its own service, as it always does.

## What it does

Run `implant-scan`. With no settings, it:

1. **Scans the whole system**: your home folder and every local drive (fixed and USB; not network drives, and
   not system folders such as `Windows` or `Program Files`). It looks for:
   - the hidden runner in `~/.node_modules`, loader processes, connections to the attacker's servers;
   - start-up items, trojanized editors (VS Code / Cursor), unsafe editor settings;
   - in project folders: code hidden after long runs of spaces, `node init` npm hooks, fake fonts and images
     that are really JavaScript, VS Code `folderOpen` tasks, Gradle / background-node launchers, payload-only
     files, suspicious git hooks.
2. **Says whether this machine is infected:** `CLEAN`, `SUSPICIOUS` or `LIKELY INFECTED`.
3. **Removes the malware** where the fix is mechanical, without asking:
   - code hidden after a long run of spaces is cut out, and the rest of the file is left as it was;
   - the `node init` step is taken out of npm scripts;
   - auto-run tasks that start a fake font are taken out of `.vscode/tasks.json`;
   - fake fonts/images, payload-only files, malicious git hooks and the hidden runner are moved out.

   Every file it changes or removes is first **copied to the quarantine folder** (locked, with a `manifest.json`
   of original path, SHA-256, reason and time), so nothing is lost. Each edited file is scanned again afterwards.
4. **Lists the repos to commit:** for each repo it changed, the files, plus the `git add` / `git commit`
   commands. It never stages, commits or pushes for you.
5. Lists what it could not fix itself (a running process, a start-up entry, a trojanized app, a file it can't
   edit safely), with what to do for each.

`--scan-only` only scans and changes nothing. Optional extras: `--git` (git cleanup, below) and `--agent`
(an AI agent for what is left).

It knows **this** malware family and close variants. It is not a general antivirus: pair it with Malwarebytes /
Microsoft Defender, LuLu and BlockBlock.

### How long it takes

The first scan reads every script and config file on every drive. On a PC with Microsoft Defender, a file read for
the first time after a reboot is slow (the antivirus checks it), so implant-scan reads 64 files at a time.
After that, scans are **quick scans**: a file that was found clean and whose size, modified time and change time are
unchanged is not read again; new and changed files always are. Measured on a Windows PC with one NVMe SSD (73,000
folders, 82,000 files read): full scan 28 s with a warm disk cache, quick scan 9 s, and reading cold files 3-10x
faster than one at a time.

- Every 7 days, and whenever implant-scan's patterns change, it reads every file again (a full scan).
- `implant-scan --full` reads every file now.
- A file with a finding is never skipped: it is read and reported on every run.
- The list of clean files is kept in the install folder (`state/scan-cache.json`). Malware already running as you
  could edit it, just as it could edit implant-scan itself; the weekly full scan reads everything regardless.

### Optional: git cleanup (`--git`, or `--prune-only` for only this)

For every repo under the scanned folders, with repo hooks, `core.fsmonitor` and `ext::` remotes switched off:
- `git fetch --prune`;
- deletes local branches whose GitHub branch is gone, including unmerged ones, with no backup. Each one's SHA is
  logged, so it can be brought back with `git branch <name> <sha>` for a few weeks. A branch checked out here or
  in another worktree is kept;
- checks every commit fetched from GitHub since its last check for the malware's patterns, **before** you pull
  or run them.

If a live implant is found, the git steps are skipped and your SSH keys are not unlocked.

### Optional: AI agent (`--agent claude|codex|agy|auto`)

Opens an AI coding agent for the findings that are left, with strict rules: verify each finding first;
quarantine, never delete; never push; ask before anything outside the allowed steps. Claude Code runs with
`--permission-mode auto` and `git push` denied, Codex with `--approve-for-me`; a bypass flag is never used. The
agent sends what it reads (the report, flagged files) to its own service.

An older Claude Code without auto mode (for example 2.0.55) still opens, but asks before each step. Run
`claude update` to get auto mode.

## Install

Needs Node.js 18+ (`node --version`). No admin rights needed.

1. Download **`implant-scan-vX.Y.Z.zip`** from the [latest release](../../releases/latest). Not "Source code (zip)":
   that has no signed manifest, and the installer refuses it. Optional: check the zip's SHA-256 against `SHA256SUMS`.
2. Unzip it and run the installer from the unzipped folder:

   **macOS** (Terminal):
   ```bash
   cd ~/Downloads
   unzip implant-scan-vX.Y.Z.zip
   cd implant-scan-vX.Y.Z
   node install.mjs
   ```

   **Windows** (PowerShell): first right-click the zip → Properties → tick **Unblock** → OK (or
   `Unblock-File .\implant-scan-vX.Y.Z.zip`). Extract it to a folder that OneDrive does not sync, then:
   ```powershell
   cd C:\path\to\implant-scan-vX.Y.Z
   node install.mjs
   ```

   From a source checkout (either system): `node src/install.mjs --dev` (unsigned: no integrity check, no updates).

   Options: `--yes` (no questions), `--no-login` (no log-in item).
3. The installer checks the release signature first. It prints the release key fingerprint; compare it with this one:

   ```
   Release key fingerprint: SHA256:L4Ts10ewf1WoEhBGd6YX6tqbpU6+Cx3RncxuRW6l3oc
   ```

4. It installs to `~/.implant-scan` (Windows: `%LOCALAPPDATA%\implant-scan`) and adds the `implant-scan` command:
   - macOS: `~/.local/bin/implant-scan` (if `~/.local/bin` is not on your PATH, the installer tells you the line to add
     to `~/.zshrc`);
   - Windows: `%LOCALAPPDATA%\implant-scan\bin` is added to your user PATH. Open a new PowerShell window.
5. Unless you answer `n` (or pass `--no-login`), it sets up the **log-in item**: it is not a background service, it
   only opens one window at log-in that scans at once, with `--agent auto` (Esc stops the scan). macOS: a LaunchAgent
   (`~/Library/LaunchAgents/com.implant-scan.login.plist`; macOS shows a "Background Items Added" notice). Windows: a
   scheduled task "implant-scan login", or without admin rights a `HKCU\...\CurrentVersion\Run` entry.

Check it: open a **new** terminal window and run `implant-scan version`. It shows the version, the release key and
`updates from : github.com/…`. On Windows, if the command isn't found, sign out and back in once.

A safe first run: `implant-scan --scan-only` scans and changes nothing. A plain `implant-scan` also removes what it
finds (originals go to quarantine). Only `--git` or `--prune-only` touches git, and that **deletes local branches
whose GitHub branch is gone**; see [Use](#use).

We don't offer `curl … | sh` installs, on purpose: that's the habit this malware relies on.

## Uninstall

The same command on macOS and Windows:

```
implant-scan uninstall
```

It removes **everything** install and the tool created, and asks nothing:

| | macOS | Windows |
|---|---|---|
| log-in item | `~/Library/LaunchAgents/com.implant-scan.login.plist` (and unloads it) | scheduled task "implant-scan login" or the `HKCU\…\Run` value, and its Task Manager "Startup apps" flag |
| the command | `~/.local/bin/implant-scan` | `%LOCALAPPDATA%\implant-scan\bin`, and its entry in your user PATH |
| install folder, with config, logs, state, quarantine | `~/.implant-scan` | `%LOCALAPPDATA%\implant-scan` |
| scan reports | `~/Desktop/implant-scan-reports` | `Desktop\implant-scan-reports` (or `OneDrive\Desktop\…`) |
| folders the installer created | e.g. `~/.local/bin`, `~/Library/LaunchAgents`, if they are empty now | - |
| AI agent records of implant-scan's own sessions | Claude Code: the session's folders in `~/.claude/projects`, `file-history`, `session-env`, its lines in `~/.claude/history.jsonl` and its entries in `~/.claude.json`. Codex: its session files. | same |

The quarantine holds the original of every file the clean-up changed or removed: to keep those backups, use
`implant-scan uninstall --keep-quarantine`.

Scan reports are saved on your Desktop, in `implant-scan-reports` (on Windows, wherever Windows keeps your Desktop,
for example in OneDrive). Uninstall removes that folder too: copy any report you want to keep first.

If the `implant-scan` command no longer works, run the installed copy directly:

| | Uninstall without the command |
|---|---|
| **macOS** | `node ~/.implant-scan/cli.mjs uninstall` |
| **Windows** | `node "$env:LOCALAPPDATA\implant-scan\cli.mjs" uninstall` |

Only the log-in item: `implant-scan uninstall-login` (back on with `implant-scan install-login`).

Not removed (they are not implant-scan's): the agents' own general files (e.g. Claude Code's rolling backups of
`~/.claude.json` in `~/.claude/backups`, which may still mention a session path until Claude Code rotates them),
and on macOS the Login Items entry, which macOS removes itself once the plist is gone.

## Use

| Command | What it does |
|---|---|
| `implant-scan` | scan every drive, verdict, remove the malware, list the repos to commit |
| `implant-scan --scan-only` | only the scan and the verdict: changes nothing |
| `implant-scan --full` | read every file again, not only new and changed ones |
| `implant-scan --git` / `--prune-only` | also the git cleanup / only the git cleanup |
| `implant-scan --agent claude\|codex\|agy\|auto` | also open an AI agent for what is left |
| `implant-scan set-roots ~/work,~/clients` | scan only these folders from now on (saved); `set-roots all-drives` goes back to the default |
| `implant-scan --roots ~/work` | other folders, for this run only |
| `implant-scan install-login` / `uninstall-login` | the scan window at every log-in |
| `implant-scan uninstall` | remove implant-scan and everything it created (`--keep-quarantine` keeps the backups) |
| `implant-scan allow <file>` | trust this exact file (by SHA-256) |
| `implant-scan version` | version, release key, update source, agents found |

At log-in the window starts `implant-scan --agent auto` at once, without asking anything:
- **Esc** while it scans stops the scan, counts down `Closing in 5 4 3 2 1` and closes the window.
- Otherwise it does the same as `implant-scan --agent auto`: when findings are left, Claude Code (or Codex, or agy)
  opens in that window to help clean up. At the end the window stays open so you can read the result: press any key
  to close it. If nobody does, it closes by itself after 2 minutes.
- A log-in item set up by an older version updates its own script at a log-in run of this version (or run
  `implant-scan install-login` once to do it now).

Exit codes: `0` clean, `1` suspicious, `2` likely infected (what the scan found, before the clean-up),
`3` installed copy failed its integrity check.

Our own detector code (older scanner versions, evidence tests) contains marker text on purpose. Its hashes are
listed in `known-detectors.json`, which is signed with every release, so exact copies are hidden from the results
wherever they are. A changed copy no longer matches and is reported again. A file someone else wrote (another
team's test, for example) is not listed: read it, then use `implant-scan allow <file>`.

To put a file back from quarantine: find it in `manifest.json` in the quarantine folder (`~/.implant-scan/quarantine`,
Windows: `%LOCALAPPDATA%\implant-scan\quarantine`) and copy the `copy` file back to its `original` path.

## How updates stay safe

Each release is signed (Ed25519). At every run the tool:
- checks its own installed files against the signed manifest. If they don't match, it falls back to the previous
  verified version, or refuses to run;
- asks GitHub for the latest release (no login), and installs it **only if** it is signed with the key you already
  have, every file matches, and the version is newer. A downgrade is refused. The previous version is kept for
  rollback.

The signing key never lives on a developer machine or in CI. Nothing from a download is used, not even a file name,
until the signature over its manifest checks out.

What this protects against: a corrupted or half-finished install, and a tampered or fake release, even one published
from a stolen GitHub account. What it can't protect against: malware already running as you, which can rewrite the
install folder and its key. Nothing on the same account can stop that; that's what the scan itself is for.

## Development

```
npm test                                   # Node 21+; scanner, git, release/update, log-in item, agents, review regressions
node src/cli.mjs --scan-only --roots .     # run from source (unsigned dev copy)
node src/install.mjs --dev                 # install the dev copy
node scripts/keygen.mjs --out <outside-repo>/implant-scan-release.key   # once
node scripts/release.mjs --version 1.0.0 --key <that key>               # builds dist/, prints the gh command
```

The tests build their fixtures at run time, and the scanner writes its markers so its own source never matches
them. So this repository doesn't trip the scanner, or yours.
