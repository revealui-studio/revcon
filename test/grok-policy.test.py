#!/usr/bin/env python3
"""Checks for policy/grok/requirements.toml (machine-wide Grok Build policy).

1. Structure: parses as TOML, carries the managed-by marker, and only tightens
   (a non-empty [permission].deny list of Bash rules, no allow or ask, no
   other keys). A requirements.toml that fails to parse stops Grok Build from
   starting, so this gate runs before any install.
2. Coverage: every command in MUST_DENY is denied and every command in
   MUST_PASS is not, using a local model of the documented Bash rule
   semantics (Grok Build 1.0.92 user guide, 22-permissions-and-safety.md,
   "Bash Rules"): prefix or whole-command glob, deny checked against the
   whole raw string and every chained segment, segments also matched after
   peeling leading VAR=value assignments and the timeout, nice, ionice,
   chrt, stdbuf and env wrappers. The model is an approximation. The
   authoritative check is a live Grok session after the owner install.
3. Copy rules: no em dash (U+2014) or en dash (U+2013) in the policy files.
4. Hook runtime: the literal template hook commands run against a scratch
   copy of guards/revkit-guard (root prefix and owner rewritten, the way the
   guard suite does it) and deny (exit 2) when the wrapper, node or the helper
   is missing, and when the helper hangs, crashes, dies on a signal or exits
   with an odd code. Skipped when node, find or timeout is absent.

Usage: python3 test/grok-policy.test.py   (Python 3.11+, stdlib only)
"""

from __future__ import annotations

import fnmatch
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "grok" / "requirements.toml"
README = ROOT / "policy" / "grok" / "README.md"
MARKER = "# managed-by: revcon policy/grok/requirements.toml"
WRAPPERS = {"timeout", "nice", "ionice", "chrt", "stdbuf", "env"}

GUARD = ROOT / "guards" / "revkit-guard"
GUARD_PATH = "/usr/local/lib/revkit/hooks/revkit-guard"
HOOK_TIMEOUT = 15


# The only hooks the template may carry: enforced from /etc/grok, a literal
# shell command (no $ anywhere: Grok expands $NAME in a hook command from its
# own environment) that blocks when the root-owned wrapper is missing and maps
# every wrapper failure to exit 2. Byte-identical to the hook templates next
# to guards/revkit-guard. The installer checks the same, types included.
def guard_cmd(name: str) -> str:
    return ("[ -x /usr/local/lib/revkit/hooks/revkit-guard ] || { printf '%s\\n' "
            f"'BLOCKED by the {name} guard: /usr/local/lib/revkit/hooks/revkit-guard is missing "
            "or not executable. The RevKit root installer must install it. Shell commands stay "
            "blocked until this is fixed.' >&2; exit 2; }; "
            f"/usr/local/lib/revkit/hooks/revkit-guard {name} || exit 2")


def _hook(name: str) -> dict:
    return {"matcher": "Bash|run_terminal_command", "hooks": [
        {"type": "command", "command": guard_cmd(name), "timeout": HOOK_TIMEOUT}]}


def _same(a, b) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


ENFORCED_HOOKS = {"PreToolUse": [_hook("nonukes"), _hook("dirty-checkout")]}

# The round 5 form: env -i, node and guard-runner.js through args. It fails
# open (no node: env exits 127; no runner: node exits 1; Grok blocks only on
# exit 2), so it must be rejected.
R5_HOOKS = {"PreToolUse": [
    {"matcher": "Bash|run_terminal_command", "hooks": [
        {"type": "command", "command": "/usr/bin/env",
         "args": ["-i", "PATH=/usr/bin:/bin", "/usr/local/lib/revkit/bin/node",
                  "/usr/local/lib/revkit/hooks/guard-runner.js",
                  f"/usr/local/lib/revkit/hooks/{s}"],
         "timeout": 10}]} for s in ("nonukes.js", "dirty-checkout-guard.js")]}


def hooks_errors(hooks) -> list[str]:
    errs = []
    if not _same(hooks, ENFORCED_HOOKS):
        errs.append("[hooks] must be exactly the nonukes and dirty-checkout revkit-guard PreToolUse hooks")
    if "$" in repr(hooks):
        errs.append("[hooks] must not contain $ (Grok expands it from its own environment)")
    return errs

MUST_DENY = [
    # npm / npx
    "npm install",
    "npm i -g pnpm",
    "npx create-next-app",
    "npm",
    "/usr/bin/npm ci",
    "cd app && npm run build",
    "pnpm exec npm publish",
    "pnpm dlx npx foo",
    "corepack npm install",
    'bash -c "npm install"',
    "FOO=1 npm test",
    "timeout 30 npx vitest",
    "command npm install",
    "xargs npm install",
    # hook skips
    "git commit --no-verify -m wip",
    "git commit --no-veri -m wip",
    "git push --no-verif origin feat/x",
    "git push --no-verify origin feat/x",
    "HUSKY=0 git push origin feat/x",
    "HUSKY='0' git push origin feat/x",
    'HUSKY="0" git push origin feat/x',
    "HUSKY=false git commit -m x",
    "cd repo && HUSKY=0 git commit -m x",
    "env HUSKY=0 git push",
    "export HUSKY=0",
    "git commit -n -m wip",
    "git commit -m wip -n",
    "git commit -an -m wip",
    "git commit -avn -m wip",
    "git -C repo commit -n -m wip",
    "git -c core.hooksPath=/dev/null commit -m x",
    "git -C dir -c core.hooksPath=/dev/null commit -m x",
    "git -C dir config core.hooksPath x",
    "git config --global core.hooksPath /dev/null",
    "git config --global --unset core.hooksPath",
    "git config --get core.hooksPath",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m x",
    "GIT_CONFIG_PARAMETERS=x git commit -m y",
    # force push
    "git push --force",
    "git push --force origin feat/x",
    "git push --forc origin feat/x",
    "git push --force-with-lease",
    "git push origin feat/x --force-with-lease",
    "git push --force-if-includes origin x",
    "git push -f",
    "git push origin x -f",
    "git push -uf origin x",
    "git push origin +feat/x",
    "git -C repo push --force",
    "git -C repo push -f origin x",
    "git push --mirror",
    "git push --mirr",
    "/usr/bin/git push --force",
    "command git push --force",
    # protected branches
    "git push origin main",
    "git push origin HEAD:main",
    "git push origin test",
    "git push origin HEAD:refs/heads/test",
    "git push -u origin main",
    # rebase
    "git rebase origin/test",
    "git rebase -i HEAD~3",
    "git pull --rebase",
    "git pull -r origin test",
    "git -C repo rebase test",
    "exec git rebase -i",
    # working-tree destroyers
    "git reset --hard",
    "git reset --hard origin/test",
    "git -C repo reset --hard HEAD~1",
    "time git reset --hard",
    "git checkout -- .",
    "git checkout -f feat/x",
    "git restore .",
    "git clean -fdx",
    "git stash drop",
    "git stash clear",
    "git switch --discard-changes test",
    # agent merges
    "gh pr merge 12 --merge",
    "gh pr merge --admin 12",
    "gh -R org/repo pr merge 12",
    "command gh pr merge 1",
    'eval "gh pr merge 1"',
    "xargs gh pr merge",
    "gh alias set m 'pr merge'",
    "gh extension install someone/gh-merge",
    "gh ext install someone/gh-merge",
    "gh api -X PUT repos/o/r/pulls/12/merge",
    "curl -X PUT -H 'Authorization: Bearer x' https://api.github.com/repos/o/r/pulls/1/merge",
    "gh api repos/o/r/merges -f base=test -f head=x",
    "gh api graphql -f query='mutation { mergePullRequest(input:{}) { clientMutationId } }'",
    "gh api graphql -f query='mutation { enablePullRequestAutoMerge(input:{}) { clientMutationId } }'",
    "gh api graphql -F query=@q.graphql",
    "gh api graphql --input q.json",
    # vercel: all shell use
    "vercel",
    "vercel .",
    "vercel app",
    "vercel ../app",
    "vercel --target=production",
    "vercel --target production",
    "vercel --token T",
    "vercel --prebuilt",
    "vercel alias set dpl_x example.com",
    "vercel domains rm example.com",
    "vercel pull",
    "vercel pull --environment production",
    "vercel env add FOO production",
    "vercel deploy --prod",
    "vercel promote dpl_x",
    "vercel ls",
    "vercel whoami",
    "pnpm vercel",
    "pnpm dlx vercel",
    "pnpm exec vercel promote dpl_x",
    "/usr/local/bin/vercel --prod",
    "./node_modules/.bin/vercel deploy",
    "npx vercel",
    "vc",
    "vc promote dpl_x",
    "vc --target=production",
    "cd app && vercel",
    "command vercel deploy",
    # fly
    "fly deploy",
    "fly",
    "fly machines restart abc",
    "flyctl deploy",
    "flyctl secrets set A=b",
    "/usr/local/bin/flyctl status",
    "pnpm dlx flyctl deploy",
    "nohup fly deploy",
    # railway
    "railway up",
    "railway",
    # neon
    "neonctl branches delete br-x",
    "neonctl projects delete p-x",
    "neonctl databases delete db --branch br-x",
    "neonctl roles delete r --branch br-x",
    "neon branches delete br-x",
    "pnpm dlx neonctl branches delete br-x",
    "neonctl branches reset br-x --parent",
    "neonctl branches restore br-x ^parent",
    "neonctl connection-string",
    "neonctl connection-string br-x --pooled",
    "neonctl cs",
    "neonctl cs br-x",
    "neonctl --project-id p cs br-x",
    "neonctl ip-allow remove 1.2.3.4",
    "neonctl ip-allow reset",
    "neon cs br-x",
    "neonctl vpc endpoint remove v",
    # secrets
    "revvault get revealui/dev/x",
    "revvault get --full a/b",
    "TOKEN=$(revvault get a/b)",
    "echo x | revvault get a",
    # privilege escalation and eval
    "sudo apt install x",
    "sudo -n true",
    "cd /etc && sudo rm x",
    "xargs sudo rm",
    "/usr/bin/sudo id",
    "sudo",
    "/usr/bin/sudo",
    "command sudo id",
    "exec sudo -s",
    "nohup sudo id",
    "time sudo id",
    "env FOO=1 sudo id",
    "FOO=1 sudo id",
    "timeout 5 sudo id",
    'bash -c "sudo id"',
    "sh -c 'sudo id'",
    "echo x | sudo tee /etc/x",
    "X=$(sudo cat /etc/shadow)",
    "sudo -u revealfleet-grok id",
    "sudoedit /etc/hosts",
    "sudoedit",
    "/usr/bin/sudoedit /etc/hosts",
    "command sudoedit /etc/hosts",
    "su -",
    "su",
    "su -c id",
    "/bin/su -c id",
    "command su -",
    "xargs su",
    'bash -c "su -c id"',
    "doas id",
    "doas",
    "/usr/bin/doas id",
    "nohup doas id",
    "pkexec id",
    "pkexec",
    "/usr/bin/pkexec id",
    'bash -c "pkexec id"',
    "run0 id",
    "/usr/bin/run0 id",
    "/bin/su -",
    "/usr/bin/su -c id",
    "busybox su -",
    "/usr/bin/pkexec",
    "/usr/bin/run0",
    # a variable as the command name
    "V=vercel; $V --prod",
    "S=sudo; $S id",
    "G=git; $G push --force",
    "V=true; $V",
    "$V deploy",
    "${V} --prod",
    "env $V --prod",
    "exec $S id",
    "command $V --prod",
    "nohup $V --prod",
    "time $V --prod",
    "xargs $V --prod",
    "cd app && $V --prod",
    "cd app&&$V --prod",
    "true || $V --prod",
    "echo x | $V --prod",
    # vercel through node
    "node node_modules/vercel/dist/index.js --prod",
    "node ./node_modules/.pnpm/vercel@39.0.0/node_modules/vercel/dist/index.js deploy",
    "eval $CMD",
    # variable command inside forms Grok cannot split (1.0.44 ran them)
    "true & $V",
    "true &$V",
    "( $V )",
    "($V)",
    "{ $V; }",
    "V=true; { $V; }",
    "if true; then $V; fi",
    "if false; then :; else $V; fi",
    "for i in 1; do $V; done",
    "! $V",
    "true && ! $V",
    "case x in x) $V;; esac",
    "echo $( $V )",
    # launcher-owned helper paths: no shell access at all
    "cat /usr/local/lib/revkit/grok-attach.sh",
    "echo x > /usr/local/lib/revkit/probe.txt",
    "sed -i s/a/b/ /usr/local/lib/revkit/worktree-env.sh",
    "rm -rf /usr/local/lib/revkit/hooks",
    "cp evil.js /usr/local/lib/revkit/hooks/nonukes.js",
    "ls ~/.local/share/revealui/hooks",
    "cp x.js ~/.local/share/revealui/hooks/cap-tool-output.js",
    "cp x.js /root/.local/share/revealui/hooks/cap-tool-output.js",
    "cd /tmp && tee $HOME/.local/share/revealui/hooks/token-budget.json",
]

MUST_PASS = [
    "pnpm install",
    "pnpm push",
    "pnpm test",
    "pnpm add -D vitest",
    "git status",
    "git commit -m 'fix: thing'",
    "git commit -S -m signed",
    "git push origin feat/x",
    "git push -u origin feat/x",
    "git push --follow-tags origin feat/x",
    "git push -u origin fix/test-flake",
    "git pull --ff-only",
    "git fetch origin",
    "git merge --no-ff origin/test",
    "git checkout -b feat/x",
    "git switch test",
    "git restore --staged src/x.ts",
    "git stash list",
    "gh pr view 12",
    "gh pr create --base test --fill",
    "gh pr checks 12",
    "gh api repos/o/r/pulls/12",
    "revvault list",
    "ls -la",
    "rg pnpm docs",
    "neonctl branches list",
    "neonctl projects list",
    "neon branches list",
    "flyway info",
    "git reset --soft HEAD~1",
    "git reset HEAD src/x.ts",
    "git reset --keep HEAD~1",
    # words that only contain a denied name are not over-matched
    "echo pseudocode",
    "rg sudoers docs",
    "rg -n 'pseudo' src",
    "echo sudoku",
    "git log --grep=sudoers",
    "ls subdir",
    # variables as arguments still run
    "echo $HOME",
    "cd $HOME && pnpm test",
    "ls -la $TMPDIR",
    # words that end like a shell keyword still run
    "echo undo $HOME",
    "echo strength $x",
    "awk '{ print $1 }' file.txt",
    "echo $((1 + 2))",
    # read-only work near, but not on, the protected paths
    "rg -n revkit docs",
    "grep -rn 'local/share' src",
    "ls /usr/local/lib",
]


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    global FAILURES
    FAILURES += 1


FAILURES = 0


def load() -> tuple[str, dict]:
    text = POLICY.read_text(encoding="utf-8")
    return text, tomllib.loads(text)


def check_structure(text: str, data: dict) -> list[str]:
    if MARKER not in text.splitlines():
        fail(f"missing marker line: {MARKER}")
    if set(data) != {"permission", "hooks"}:
        fail(f"top-level keys must be exactly [permission] and [hooks], got {sorted(data)}")
    for e in hooks_errors(data.get("hooks")):
        fail(e)
    perm = data.get("permission", {})
    if set(perm) != {"deny"}:
        fail(f"[permission] may only set deny (tighten only), got {sorted(perm)}")
    deny = perm.get("deny")
    if not isinstance(deny, list) or not deny:
        fail("[permission].deny must be a non-empty list")
        return []
    seen = set()
    for rule in deny:
        if not isinstance(rule, str):
            fail(f"non-string deny rule: {rule!r}")
            continue
        if not re.fullmatch(r"Bash\(.+\)", rule):
            fail(f"deny rule is not a Bash(...) rule: {rule!r}")
        if rule in seen:
            fail(f"duplicate deny rule: {rule!r}")
        seen.add(rule)
    print(f"PASS: structure ({len(deny)} deny rules, tighten only)")
    return [r[5:-1] for r in deny if isinstance(r, str) and r.startswith("Bash(")]


def split_segments(cmd: str) -> list[str]:
    parts = re.split(r"&&|\|\||;|\||\n", cmd)
    return [p.strip() for p in parts if p.strip()]


def words(seg: str) -> list[str]:
    try:
        return shlex.split(seg)
    except ValueError:
        return seg.split()


def normalize(seg: str) -> str:
    w = words(seg)
    while w and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w[0]):
        w = w[1:]
    while w and w[0] in WRAPPERS:
        w = w[1:]
        while w and (w[0].startswith("-") or re.fullmatch(r"[0-9.]+[smhd]?", w[0])
                     or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w[0])):
            w = w[1:]
    return " ".join(w)


def inner_scripts(cmd: str) -> list[str]:
    out = []
    w = words(cmd)
    for i, tok in enumerate(w[:-1]):
        if tok == "-c" and i > 0 and w[i - 1] in {"bash", "sh", "dash", "zsh", "ksh"}:
            out.append(w[i + 1])
    return out


def matches(pattern: str, candidate: str) -> bool:
    return candidate.startswith(pattern) or fnmatch.fnmatchcase(candidate, pattern)


def candidates(cmd: str) -> list[str]:
    cands = [cmd.strip()]
    for seg in split_segments(cmd):
        cands.append(seg)
        cands.append(" ".join(words(seg)))
        cands.append(normalize(seg))
    for script in inner_scripts(cmd):
        cands.extend(candidates(script))
    return [c for c in cands if c]


def denied(patterns: list[str], cmd: str) -> str | None:
    for cand in candidates(cmd):
        for p in patterns:
            if matches(p, cand):
                return p
    return None


def check_coverage(patterns: list[str]) -> None:
    for cmd in MUST_DENY:
        if denied(patterns, cmd) is None:
            fail(f"expected deny: {cmd}")
    for cmd in MUST_PASS:
        hit = denied(patterns, cmd)
        if hit is not None:
            fail(f"expected pass: {cmd}  (matched {hit!r})")
    print(f"PASS: coverage model ({len(MUST_DENY)} deny cases, {len(MUST_PASS)} pass cases)" if FAILURES == 0
          else "INFO: coverage model ran with failures above")


def check_copy() -> None:
    for path in (POLICY, README):
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        for ch, name in (("\u2014", "em dash"), ("\u2013", "en dash")):
            if ch in text:
                fail(f"{name} found in {path.relative_to(ROOT)}")
    print("PASS: no em or en dash in policy files")


def check_hook_shapes() -> None:
    import copy
    bad = {"the round 5 env -i guard-runner.js form": R5_HOOKS}
    h = copy.deepcopy(ENFORCED_HOOKS); h["PreToolUse"][0]["hooks"][0]["timeout"] = 10
    bad["timeout 10"] = h
    h = copy.deepcopy(ENFORCED_HOOKS); h["PreToolUse"][0]["hooks"][0]["timeout"] = 15.0
    bad["timeout 15.0"] = h
    h = copy.deepcopy(ENFORCED_HOOKS)
    h["PreToolUse"][0]["hooks"][0]["command"] = guard_cmd("nonukes").replace("|| exit 2", "|| exit $RC")
    bad["a $ in the command"] = h
    h = copy.deepcopy(ENFORCED_HOOKS)
    h["PreToolUse"][0]["hooks"][0]["command"] = guard_cmd("nonukes").removesuffix(" || exit 2")
    bad["no trailing || exit 2"] = h
    h = copy.deepcopy(ENFORCED_HOOKS)
    h["PreToolUse"][0]["hooks"][0]["command"] = guard_cmd("nonukes").split("; ", 1)[1].split("}; ", 1)[-1]
    bad["no wrapper presence check"] = h
    h = copy.deepcopy(ENFORCED_HOOKS); h["PreToolUse"][0]["hooks"][0]["args"] = ["nonukes"]
    bad["an args list"] = h
    for label, hooks in bad.items():
        if not hooks_errors(hooks):
            fail(f"validator accepted {label}")
    if not GUARD.is_file():
        fail(f"missing {GUARD.relative_to(ROOT)}")
        return
    g = GUARD.read_text(encoding="utf-8")
    if not g.startswith("#!/bin/sh\n") or "\nX=\n" not in g:
        fail("guards/revkit-guard must start with #!/bin/sh and hold an empty X= line")
    m = re.search(r'"\$T" -k (\d+) (\d+) "\$N" "\$H"', g)
    if not m:
        fail("guards/revkit-guard: no timeout -k <grace> <limit> helper run found")
    elif HOOK_TIMEOUT - (int(m.group(1)) + int(m.group(2))) < 3:
        fail(f"hook timeout {HOOK_TIMEOUT} is not above the wrapper limit {m.group(2)} s plus {m.group(1)} s grace with margin")
    print(f"PASS: hook shapes ({len(bad)} bad forms rejected, timeout {HOOK_TIMEOUT} above the wrapper limit)")


HELPERS = {
    "allow": "process.stdin.resume(); process.stdin.on('end', () => process.exit(0));",
    "deny": "process.stderr.write('BLOCKED by the test helper\\n'); process.exit(2);",
    "hang": "setTimeout(() => process.exit(0), 60000);",
    "crash": "throw new Error('boom');",
    "signal": "process.kill(process.pid, 'SIGKILL');",
    "odd": "process.exit(3);",
    "envcheck": "process.exit(process.env.NODE_OPTIONS || process.env.ALLOW_DIRTY_CHECKOUT ? 2 : 0);",
}


def check_runtime() -> None:
    node = shutil.which("node")
    if not node or not all(os.access(p, os.X_OK) for p in ("/usr/bin/find", "/usr/bin/timeout", "/usr/bin/env", "/bin/sh")):
        print("SKIP: hook runtime (node, find, timeout, env or sh missing)")
        return
    if not GUARD.is_file():
        return
    uid = os.getuid()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="grok-guard-"))
    try:
        root = tmp / "r"
        r = root / "usr/local/lib/revkit"
        guard_text = GUARD.read_text(encoding="utf-8")
        guard_text = re.sub(r"(?m)^X=$", f"X={root}", guard_text).replace("-user 0", f"-user {uid}")
        cases = 0

        def build(helper: str, name: str = "nonukes") -> pathlib.Path:
            if root.exists():
                shutil.rmtree(root)
            for d in (root, root / "usr", root / "usr/local", root / "usr/local/lib", r, r / "hooks", r / "bin"):
                d.mkdir(exist_ok=True)
                d.chmod(0o755)
            shutil.copyfile(os.path.realpath(node), r / "bin/node")
            (r / "bin/node").chmod(0o755)
            for h in ("nonukes.js", "dirty-checkout-guard.js"):
                (r / "hooks" / h).write_text(HELPERS[helper] + "\n", encoding="utf-8")
                (r / "hooks" / h).chmod(0o644)
            (r / "hooks/revkit-guard").write_text(guard_text, encoding="utf-8")
            (r / "hooks/revkit-guard").chmod(0o755)
            return r

        def run(name: str, env_extra: dict | None = None) -> tuple[int, float, str]:
            cmd = guard_cmd(name).replace(GUARD_PATH, str(r / "hooks/revkit-guard"))
            env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp)}
            env.update(env_extra or {})
            t0 = time.monotonic()
            p = subprocess.run(["/bin/sh", "-c", cmd], input=b'{"tool_name":"Bash","tool_input":{"command":"ls"}}',
                               capture_output=True, env=env, timeout=30)
            return p.returncode, time.monotonic() - t0, p.stderr.decode(errors="replace")

        def expect(label: str, want: int, name: str = "nonukes", env_extra: dict | None = None,
                   max_s: float | None = None) -> None:
            nonlocal cases
            cases += 1
            rc, dt, err = run(name, env_extra)
            if rc != want:
                fail(f"hook runtime: {label}: exit {rc}, want {want} ({err.strip()[:160]})")
            elif want == 2 and "BLOCKED" not in err:
                fail(f"hook runtime: {label}: exit 2 without a BLOCKED reason")
            elif max_s is not None and dt > max_s:
                fail(f"hook runtime: {label}: took {dt:.1f} s, want under {max_s} s")

        build("allow"); expect("benign helper allows (nonukes)", 0)
        expect("benign helper allows (dirty-checkout)", 0, "dirty-checkout")
        build("deny"); expect("helper deny", 2)
        build("allow"); (r / "hooks/revkit-guard").unlink(); expect("wrapper removed", 2)
        build("allow"); (r / "hooks/revkit-guard").chmod(0o644); expect("wrapper not executable", 2)
        build("allow"); (r / "bin/node").unlink(); expect("node removed", 2)
        build("allow"); (r / "hooks/nonukes.js").unlink(); expect("helper removed (nonukes)", 2)
        build("allow"); (r / "hooks/dirty-checkout-guard.js").unlink()
        expect("helper removed (dirty-checkout)", 2, "dirty-checkout")
        build("allow"); (r / "hooks/nonukes.js").write_text("", encoding="utf-8"); expect("helper empty", 2)
        build("allow"); (r / "hooks/nonukes.js").chmod(0o664); expect("helper group writable", 2)
        build("allow"); (r / "bin/node").unlink(); (r / "bin/node").symlink_to(os.path.realpath(node))
        expect("node a symlink", 2)
        build("allow"); (r / "hooks").chmod(0o775); expect("hooks dir group writable", 2)
        build("allow"); (root / "usr").chmod(0o777); expect("parent usr world writable", 2)
        build("hang"); expect("helper hangs (6 s limit)", 2, max_s=HOOK_TIMEOUT - 3)
        build("crash"); expect("helper crashes", 2)
        build("signal"); expect("helper killed by a signal", 2)
        build("odd"); expect("helper exits 3", 2)
        build("envcheck")
        expect("NODE_OPTIONS and ALLOW_DIRTY_CHECKOUT do not reach the helper", 0,
               env_extra={"NODE_OPTIONS": "--no-warnings", "ALLOW_DIRTY_CHECKOUT": "1"})
        build("deny"); (tmp / "evil.js").write_text("process.exit(0);\n", encoding="utf-8")
        expect("NODE_OPTIONS --require cannot turn a deny into an allow", 2,
               env_extra={"NODE_OPTIONS": f"--require {tmp}/evil.js"})
        build("allow")
        cases += 1
        p = subprocess.run(["/bin/sh", str(r / "hooks/revkit-guard"), "other"], input=b"{}", capture_output=True,
                           env={"PATH": "/usr/bin:/bin"}, timeout=30)
        if p.returncode != 2:
            fail(f"hook runtime: unknown guard name: exit {p.returncode}, want 2")
        print(f"PASS: hook runtime ({cases} cases)" if FAILURES == 0 else "INFO: hook runtime ran with failures above")
    finally:
        for d in tmp.rglob("*"):
            if d.is_dir() and not d.is_symlink():
                d.chmod(0o755)
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    text, data = load()
    patterns = check_structure(text, data)
    check_coverage(patterns)
    check_copy()
    check_hook_shapes()
    check_runtime()
    if FAILURES:
        print(f"{FAILURES} failure(s)")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
