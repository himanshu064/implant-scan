# implant-scan

implant-scan finds and removes one family of Node.js malware. This malware hides inside code projects: in
config files, fake font files, VS Code tasks and npm scripts. It works on macOS and Windows.

- No account, no login, nothing to sign up for.
- Your files stay on your computer. It only talks to GitHub to check for updates.
- It knows this one malware family. It is not a full antivirus, so keep Microsoft Defender or Malwarebytes too.

## Quick commands

1. Download the zip from the [latest release](https://github.com/himanshu064/implant-scan/releases/latest), unzip it,
   and run `node install.mjs` in the unzipped folder (full steps in [Install](#install)).
   It adds a log-in entry, so a window scans automatically every time you log in. Press **Esc** in that window to
   stop the scan.
2. Check it's installed: `implant-scan version`
3. Run a scan by hand any time: `implant-scan`
4. Get help from Claude Code or Codex with the clean-up: `implant-scan --agent claude` or `implant-scan --agent codex`

## What it does

When you run `implant-scan`, it:

1. Scans your home folder and every local drive. It skips system folders such as `Windows` and `Program Files`, and network drives.
2. Tells you the result: `CLEAN`, `SUSPICIOUS` or `LIKELY INFECTED`.
3. Removes the malware it can safely remove. Before it changes or removes a file, it saves a copy in a
   quarantine folder, so nothing is lost.
4. Lists the repos it changed, with the `git add` / `git commit` commands. It never commits or pushes for you.
5. Lists anything it couldn't fix by itself, with what to do.

## Install

You need **Node.js 18 or newer**. Check with `node --version`. You don't need admin rights.

### Step 1: Download

Download the zip from the latest release:

**https://github.com/himanshu064/implant-scan/releases/latest**

On that page, under **Assets**, click **`implant-scan-v1.0.4.zip`** (the version number may be higher).
Direct link for v1.0.4:
https://github.com/himanshu064/implant-scan/releases/download/v1.0.4/implant-scan-v1.0.4.zip

Don't download **"Source code (zip)"**. It isn't signed, and the installer will refuse it.

### Step 2: Unzip and install

You don't need WinRAR or any other tool. macOS and Windows can both unzip it.

**macOS**: open **Terminal** and run:

```bash
cd ~/Downloads
unzip implant-scan-v1.0.4.zip
cd implant-scan-v1.0.4
node install.mjs
```

(You can also double-click the zip in Finder to unzip it, then run the last two lines.)

**Windows**: open **PowerShell** and run:

```powershell
cd $HOME\Downloads
Unblock-File .\implant-scan-v1.0.4.zip
Expand-Archive .\implant-scan-v1.0.4.zip -DestinationPath .
cd .\implant-scan-v1.0.4
node install.mjs
```

If you'd rather use the mouse: right-click the zip → **Properties** → tick **Unblock** → **OK**. Then right-click →
**Extract All**. Open PowerShell in the folder that has `install.mjs` in it and run `node install.mjs`.
Don't unzip it into a OneDrive folder.

### Step 3: Answer the installer

- It checks the signature first and prints a fingerprint. It should be:
  ```
  SHA256:L4Ts10ewf1WoEhBGd6YX6tqbpU6+Cx3RncxuRW6l3oc
  ```
  If it's different, stop and don't use it.
- **"Scan at every log-in? [Y/n]"**: press **Enter** for yes. A window will then scan at every log-in.
  Press `n` if you only want to run it by hand.

### Step 4: Check that it works

Close the terminal and open a **new** one, then run:

```
implant-scan version
```

On Windows, if you get "not recognized", sign out and back in once.

## Prompts you may see (say yes)

These come from macOS, Windows or Claude Code, not from implant-scan. They are expected:

| Prompt | What to do |
|---|---|
| macOS: **"Terminal would like to access files in your Desktop / Documents / Downloads folder"** | **Allow**. Otherwise those folders are not scanned. |
| macOS: **"Background Items Added"** notice | That is the log-in scan you just turned on. Nothing to do. |
| Claude Code: **"Quick safety check: Is this a project you created or one you trust?"** | You should not see it any more. implant-scan marks only its own folder (`~/.implant-scan`, Windows `%LOCALAPPDATA%\implant-scan`) as trusted in Claude's `.claude.json`, the way Claude Code's docs describe, right before it opens Claude. If it still appears for that folder, answer **Yes, I trust this folder**. The flagged (infected) folders are never marked or given to Claude as folders: it reads and cleans those files by their full path. Uninstall removes the mark. |
| Claude Code: asks to turn on **auto mode**, or asks to allow a step | **Yes**. implant-scan starts Claude in auto mode and has already blocked `git push`. |
| Claude Code: **"This Claude Code has no auto mode"** (printed by implant-scan) | Claude still works, but asks before every step. Run `claude update` to fix it. |

## How to use it

Start with a scan that changes nothing:

```
implant-scan --scan-only
```

| Command | What it does |
|---|---|
| `implant-scan` | Scan, then remove what it finds (copies go to quarantine) |
| `implant-scan --scan-only` | Scan only. Changes nothing |
| `implant-scan --agent auto` | Also open Claude Code (or Codex) to help with what's left |
| `implant-scan --roots D:\work` | Scan only this folder this time |
| `implant-scan set-roots ~/work,~/clients` | Always scan only these folders (`set-roots all-drives` to undo) |
| `implant-scan --full` | Read every file again, not only new or changed ones |
| `implant-scan --git` | Also clean up git (see the warning below) |
| `implant-scan allow <file>` | Mark a file as safe, so it isn't reported again (until it changes) |
| `implant-scan unallow <file>` | Undo `allow`, also for a file the AI agent marked as a false positive |
| `implant-scan version` | Show version and update info |
| `implant-scan uninstall` | Remove implant-scan completely |

**False positives are remembered.** When the AI agent reads a flagged file in full and finds it harmless (for
example your own clean-up script that only contains the marker text as a search term), it lists the file, and
when the agent session ends implant-scan adds it to the trusted list, exactly like `allow`. That file is not
reported again while it stays unchanged; if it changes by one byte, it is checked again. Every report ends with
the list of these files, so nothing is hidden, and `implant-scan unallow <file>` undoes one.

**Careful with `--git` and `--prune-only`.** They **delete local branches** whose branch on GitHub is gone, even
unmerged ones. The plain `implant-scan` command never touches git.

### The scan at log-in

After you log in, a window opens and scans straight away.

- Press **Esc** to stop it. The window closes after 5 seconds.
- If anything is left to clean up, Claude Code (or Codex) opens in that window to help.
- At the end, press any key to close the window. If you don't, it closes after 2 minutes.

Turn it off with `implant-scan uninstall-login`, and back on with `implant-scan install-login`.

### Reports and quarantine

- Reports are saved on your Desktop, in `implant-scan-reports`.
- Copies of changed or removed files are kept in the quarantine folder:
  - macOS: `~/.implant-scan/quarantine`
  - Windows: `%LOCALAPPDATA%\implant-scan\quarantine`

  To get a file back, open `manifest.json` in that folder, find the file, and copy it back to its `original` path.

### Clean-up help from AI (optional)

With `--agent`, implant-scan opens Claude Code, Codex or agy and gives it strict rules. The agent must check each
finding first, quarantine instead of delete, never push, and ask before anything else. Keep in mind the agent sends
what it reads (the report and the flagged files) to its own service.

## Updates

implant-scan updates itself. Each release is signed. It only installs an update when the signature matches the key you
installed with and the version is newer. If its own files have been changed, it goes back to the last good version, or
refuses to run.

## Uninstall

```
implant-scan uninstall
```

This removes everything implant-scan added: the command, the log-in item, the install folder, the quarantine and the
reports folder on your Desktop. Copy any reports you want to keep first. To keep the quarantine copies, use
`implant-scan uninstall --keep-quarantine`.

If the `implant-scan` command doesn't work anymore:

- macOS: `node ~/.implant-scan/cli.mjs uninstall`
- Windows: `node "$env:LOCALAPPDATA\implant-scan\cli.mjs" uninstall`

## For developers

```
npm test                                  # needs Node 21+
node src/cli.mjs --scan-only --roots .    # run from source
node src/install.mjs --dev                # install from source (unsigned, no updates)
```

The tests build their malware samples while they run, so this repo won't set off the scanner (or yours).
