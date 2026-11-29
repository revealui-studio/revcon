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

Usage: python3 test/grok-policy.test.py   (Python 3.11+, stdlib only)
"""

from __future__ import annotations

import fnmatch
import pathlib
import re
import shlex
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
POLICY = ROOT / "policy" / "grok" / "requirements.toml"
README = ROOT / "policy" / "grok" / "README.md"
MARKER = "# managed-by: revcon policy/grok/requirements.toml"
WRAPPERS = {"timeout", "nice", "ionice", "chrt", "stdbuf", "env"}

# The only hooks the template may carry: enforced from /etc/grok, started
# through /usr/bin/env -i (no inherited environment), a root-owned node and
# guard-runner.js, on root-owned scripts under /usr/local/lib/revkit. The
# installer checks the same, types included.
def _hook(script: str) -> dict:
    return {"matcher": "Bash|run_terminal_command", "hooks": [
        {"type": "command", "command": "/usr/bin/env",
         "args": ["-i", "PATH=/usr/bin:/bin", "/usr/local/lib/revkit/bin/node",
                  "/usr/local/lib/revkit/hooks/guard-runner.js",
                  f"/usr/local/lib/revkit/hooks/{script}"],
         "timeout": 10}]}


def _same(a, b) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


ENFORCED_HOOKS = {"PreToolUse": [_hook("nonukes.js"), _hook("dirty-checkout-guard.js")]}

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
    if not _same(data.get("hooks"), ENFORCED_HOOKS):
        fail("[hooks] must be exactly the nonukes and dirty-checkout-guard PreToolUse hooks")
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


def main() -> int:
    text, data = load()
    patterns = check_structure(text, data)
    check_coverage(patterns)
    check_copy()
    if FAILURES:
        print(f"{FAILURES} failure(s)")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
