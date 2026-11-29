#!/usr/bin/env bash
# check-no-em-dash.test.sh: prove the em dash gate fails closed.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/revcon-emdash.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

git -C "$tmp" init -q
mkdir -p "$tmp/profiles/p/revealui/rules" "$tmp/docs"
printf 'clean rule\n' > "$tmp/profiles/p/revealui/rules/ok.md"
printf 'docs are out of scope %s here\n' "$(printf '\xe2\x80\x94')" > "$tmp/docs/note.md"
git -C "$tmp" add -A

if ! bash "$REPO_ROOT/scripts/check-no-em-dash.sh" --root "$tmp" >/dev/null 2>&1; then
  echo "FAIL: clean rule tree was rejected"; exit 1
fi

printf 'bad %s rule\n' "$(printf '\xe2\x80\x94')" > "$tmp/profiles/p/revealui/rules/bad.md"
git -C "$tmp" add -A
if bash "$REPO_ROOT/scripts/check-no-em-dash.sh" --root "$tmp" >/dev/null 2>&1; then
  echo "FAIL: em dash in a rule was accepted"; exit 1
fi
git -C "$tmp" rm -q --cached "$tmp/profiles/p/revealui/rules/bad.md"
rm "$tmp/profiles/p/revealui/rules/bad.md"

mkdir -p "$tmp/.revealui/adapters/grok/hooks"
printf '{"x":"a &mdash; b"}\n' > "$tmp/.revealui/adapters/grok/hooks/nonukes.json"
git -C "$tmp" add -A
if bash "$REPO_ROOT/scripts/check-no-em-dash.sh" --root "$tmp" >/dev/null 2>&1; then
  echo "FAIL: em dash entity in a hook template was accepted"; exit 1
fi

echo "PASS: check-no-em-dash fails closed on rules and hook templates"
