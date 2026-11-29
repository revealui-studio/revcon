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
3. Copy rules: no em dash (U+2014) in the policy files.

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
    # hook skips
    "git commit --no-verify -m wip",
    "git push --no-verify origin feat/x",
    "HUSKY=0 git push origin feat/x",
    "cd repo && HUSKY=0 git commit -m x",
    "env HUSKY=0 git push",
    "export HUSKY=0",
    "git commit -n -m wip",
    "git commit -m wip -n",
    "git commit -an -m wip",
    "git -C repo commit -n -m wip",
    "git -c core.hooksPath=/dev/null commit -m x",
    "git config --global core.hooksPath /dev/null",
    "git config --global --unset core.hooksPath",
    # force push
    "git push --force",
    "git push --force origin test",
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
    # rebase
    "git rebase origin/test",
    "git rebase -i HEAD~3",
    "git pull --rebase",
    "git pull -r origin test",
    "git -C repo rebase test",
    # agent merges
    "gh pr merge 12 --merge",
    "gh pr merge --admin 12",
    "gh -R org/repo pr merge 12",
    "gh api -X PUT repos/o/r/pulls/12/merge",
    "gh api repos/o/r/merges -f base=test -f head=x",
    "gh api graphql -f query='mutation { mergePullRequest(input:{}) { clientMutationId } }'",
    "gh api graphql -f query='mutation { enablePullRequestAutoMerge(input:{}) { clientMutationId } }'",
    # hosting env and deploys
    "vercel env add FOO production",
    "vercel env pull .env.local",
    "vercel --scope team env rm FOO",
    "vercel deploy",
    "vercel deploy --prod",
    "vercel --prod",
    "vercel redeploy dpl_x",
    "vercel promote dpl_x",
    "vercel rollback",
    "pnpm vercel deploy",
    "pnpm dlx vercel env ls",
    "pnpm exec vercel --prod",
    "./node_modules/.bin/vercel deploy",
    "vc deploy",
    # bare vercel deploys
    "vercel",
    "vercel .",
    "vercel ./apps/web",
    "vercel --yes",
    "vercel -y",
    "cd app && vercel",
    "vc",
    # fly
    "fly deploy",
    "fly",
    "fly machines restart abc",
    "fly scale count 2",
    "flyctl deploy",
    "flyctl secrets set A=b",
    "/usr/local/bin/flyctl status",
    "pnpm dlx flyctl deploy",
    # neon deletes
    "neonctl branches delete br-x",
    "neonctl projects delete p-x",
    "neonctl databases delete db --branch br-x",
    "neonctl roles delete r --branch br-x",
    "neon branches delete br-x",
    "pnpm dlx neonctl branches delete br-x",
    # reset --hard
    "git reset --hard",
    "git reset --hard origin/test",
    "git -C repo reset --hard HEAD~1",
    # secrets
    "revvault get revealui/dev/x",
    "revvault get --full a/b",
    "TOKEN=$(revvault get a/b)",
    "echo x | revvault get a",
    # privilege escalation
    "sudo apt install x",
    "sudo -n true",
    "cd /etc && sudo rm x",
    "xargs sudo rm",
    "/usr/bin/sudo id",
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
    "git pull --ff-only",
    "git fetch origin",
    "git merge --no-ff origin/test",
    "git config --get core.hooksPath",
    "gh pr view 12",
    "gh pr create --base test --fill",
    "gh pr checks 12",
    "gh api repos/o/r/pulls/12",
    "vercel ls",
    "vercel logs dpl_x",
    "vercel inspect dpl_x",
    "vercel ls --environment production",
    "revvault list",
    "vercel whoami",
    "vercel domains ls",
    "vercel project ls",
    "neonctl branches list",
    "neonctl projects list",
    "neon branches list",
    "flyway info",
    "git reset --soft HEAD~1",
    "git reset HEAD src/x.ts",
    "git reset --keep HEAD~1",
    "ls -la",
    "rg npm docs",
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
    if set(data) != {"permission"}:
        fail(f"top-level keys must be exactly [permission], got {sorted(data)}")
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
        if path.exists() and "\u2014" in path.read_text(encoding="utf-8"):
            fail(f"em dash found in {path.relative_to(ROOT)}")
    print("PASS: no em dash in policy files")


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
