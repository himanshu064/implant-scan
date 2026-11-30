import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { tmp, write, M, pad, node, SRC, gitEnv, git } from "./helpers.mjs";

function setup() {
  const home = tmp("githome");
  const env = gitEnv(home);
  const origin = path.join(home, "origin.git");
  git(home, ["init", "-q", "--bare", "-b", "main", origin], env);
  const work = path.join(home, "work", "app");
  git(home, ["clone", "-q", origin, work], env);
  write(path.join(work, "README.md"), "hello\n");
  git(work, ["add", "."], env); git(work, ["commit", "-q", "-m", "init"], env); git(work, ["push", "-q", "-u", "origin", "main"], env);
  for (const b of ["merged-branch", "unmerged-branch", "worktree-branch", "kept-branch"]) {
    git(work, ["checkout", "-q", "-b", b, "main"], env);
    if (b !== "merged-branch") { write(path.join(work, `${b}.txt`), b + "\n"); git(work, ["add", "."], env); git(work, ["commit", "-q", "-m", b], env); }
    git(work, ["push", "-q", "-u", "origin", b], env);
  }
  git(work, ["checkout", "-q", "main"], env);
  git(work, ["worktree", "add", "-q", path.join(home, "wt", "app-wt"), "worktree-branch"], env);
  // branches deleted on GitHub (here: on the bare origin); kept-branch stays
  for (const b of ["merged-branch", "unmerged-branch", "worktree-branch"]) git(origin, ["branch", "-D", b], env);
  return { home, env, origin, work };
}
const cli = (home, env, extra = [], input = "") =>
  node(path.join(SRC, "cli.mjs"), ["--prune-only", "--no-update", "--roots", path.join(home, "work"), ...extra], { env: { ...env, HOME: home, USERPROFILE: home, IMPLANT_SCAN_HOME: path.join(home, ".implant-scan") }, input });

test("fetch --prune, then gone branches are deleted locally (merged or not); worktree branches are kept", () => {
  const { home, env, work } = setup();
  const r = cli(home, env, ["--yes"]);
  assert.equal(r.code, 0, r.out + r.err);
  const left = git(work, ["branch", "--format=%(refname:short)"], env).split("\n");
  assert.ok(!left.includes("merged-branch"), "merged gone branch deleted");
  assert.ok(!left.includes("unmerged-branch"), "unmerged gone branch deleted (no backup, by decision)");
  assert.ok(left.includes("worktree-branch"), "branch checked out in a worktree is kept");
  assert.ok(left.includes("kept-branch") && left.includes("main"), "branches still on origin are untouched");
  assert.match(r.out, /2 gone branch\(es\) deleted, 1 kept/);
  assert.match(r.out, /kept {4}worktree-branch \(checked out\)/, "kept by OUR worktree check, not by git refusing");
  const logs = fs.readdirSync(path.join(home, ".implant-scan", "logs"));
  const log = fs.readFileSync(path.join(home, ".implant-scan", "logs", logs[0]), "utf8");
  assert.match(log, /deleted gone branch unmerged-branch \([0-9a-f]{40}\)/, "log keeps the SHA for recovery");
});

test("a poisoned commit fetched from origin is reported before anyone pulls it", () => {
  const { home, env, origin, work } = setup();
  const other = path.join(home, "attacker-clone");
  git(home, ["clone", "-q", origin, other], env);
  write(path.join(other, "tailwind.config.js"), "module.exports = {};" + pad(199) + M.bx + "\n");
  git(other, ["add", "."], env); git(other, ["commit", "-q", "-m", "chore: update config"], env); git(other, ["push", "-q", "origin", "main"], env);
  const r = cli(home, env, ["--yes"]);
  assert.equal(r.code, 2, r.out + r.err);
  assert.match(r.out, /NEW COMMIT origin\/main/);
  assert.match(r.out, /tailwind\.config\.js/);
  assert.ok(!fs.existsSync(path.join(work, "tailwind.config.js")), "nothing was pulled into the working tree");
});

test("an unreachable remote is reported and does not block the run", () => {
  const { home, env, work } = setup();
  git(work, ["remote", "set-url", "origin", path.join(home, "does-not-exist.git")], env);
  const r = cli(home, env, ["--yes"]);
  assert.equal(r.code, 0, r.out + r.err);
  assert.match(r.out, /fetch failed: .*app/);
});
