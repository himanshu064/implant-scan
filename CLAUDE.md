# implant-scan: notes for Claude Code

A standalone, public, dependency-free Node.js tool that finds and helps clean up one Node.js implant /
repo-poisoning malware family, by hand or at every log-in (macOS + Windows). Read `README.md` for what it does.

## If `private/` exists, read this first
- `private/HANDOFF-windows.md`: **current task**, step-by-step, with expected results.
- `private/plan.md`: the full plan and decisions. §10 is the implementation, §11 the independent review and fixes.
- `private/evidence/`: every test result so far.

`private/` names client repos, accounts and local paths. It is git-ignored: **never publish, push or paste it anywhere.**

## Layout
- `src/implant-scan.mjs`: the scanner (read-only).
- `src/cli.mjs`: the `implant-scan` command.
- `src/lib.mjs`: shared helpers.
- `src/install.mjs`: the installer.
- `src/patterns.txt`: the new-commit patterns.
- `src/agent-rules.md`: rules for the AI agent.
- `scripts/keygen.mjs`, `scripts/release.mjs`: signing and releases. `scripts/make-test-finding.mjs`: a harmless sample finding.
- `test/*.test.mjs`: `npm test` (Node 21+).
- `windows-pc-proof/`: the Windows proof run.

## Rules for changing this code
1. **Evidence first.** Use the `verify-with-evidence` skill (`.claude/skills/`). For a bug: write a test that fails, fix it, then show that it passes. Never claim Windows works without a Windows run.
2. **`npm test` must pass** before you say something is done. Keep the evidence in `private/evidence/NN-<what>-<date>.txt`.
3. **Never write marker text literally** in any repo file: attacker IPs, loader strings, `nohup`+`node`, the Gradle task name, and so on. Build them from pieces, as in `test/helpers.mjs`, or write regexes whose source can't match themselves (`npm-w[s]`). Check with:
   `for f in src/* test/* scripts/* README.md; do grep -HnE -f src/patterns.txt "$f"; done` (expect no output), and
   `node src/implant-scan.mjs --quiet --report <tmp>/r .` (expect 0 findings outside `private/`).
4. **Safety decisions:**
   - Gone branches are deleted with no backup (owner's decision). Branches checked out in any worktree are kept.
   - Agents run in auto mode (owner's decision, 25 Nov 2026): Claude `--permission-mode auto`, Codex
     `--approve-for-me`, never a bypass/skip-permissions flag. They quarantine instead of delete, never push
     (`git push` denied), and ask before anything outside `agent-rules.md`'s allowed steps.
   - Nothing from a download is used before the signature over its manifest checks out.
   - Git always runs with hooks, fsmonitor and `ext::` off, and with every inherited `GIT_*` variable removed.
5. Do not run `implant-scan --git` or `--prune-only` on the user's real repo folders without saying so first: they **really delete** local branches whose GitHub branch is gone. A plain `implant-scan` (no `--scan-only`) doesn't touch git, but it does change files: it removes the malware it finds and moves the originals to quarantine, so say so before running that on real folders too.
6. Commit as the repository's configured git identity. No AI co-author lines.
