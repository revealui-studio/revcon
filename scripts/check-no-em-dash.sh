#!/usr/bin/env bash
# check-no-em-dash.sh
#
# Fails when a tracked rule file contains the em dash character (U+2014) or
# one of its HTML entities. Rule trees ship into every fleet repo through
# link.sh, so one stray character here spreads everywhere.
#
# Scope: tracked files under any rules/ directory, generator rule skills
# (skills/rule-*), and Grok hook templates (adapters/grok/hooks).
# This file never contains the character itself; the byte pattern is built
# with printf.
#
# Usage:
#   bash scripts/check-no-em-dash.sh
#   bash scripts/check-no-em-dash.sh --root /path/to/fixture
#
# Exit: 0 clean, 1 violation, 2 usage or setup error.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) REPO_ROOT="$(cd "$2" && pwd)"; shift 2 ;;
    -h|--help) echo "Usage: check-no-em-dash.sh [--root DIR]"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if ! git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "[no-em-dash] error: not a git work tree: $REPO_ROOT" >&2
  exit 2
fi

em="$(printf '\xe2\x80\x94')"
entity_pattern='&mdash;|&#8212;|&#x2014;|&#X2014;'

files=()
while IFS= read -r -d '' f; do
  case "$f" in
    rules/*|*/rules/*|*/skills/rule-*|*adapters/grok/hooks/*) files+=("$f") ;;
  esac
done < <(git -C "$REPO_ROOT" ls-files -z)

fail=0
for f in "${files[@]+"${files[@]}"}"; do
  abs="$REPO_ROOT/$f"
  [[ -f "$abs" ]] || continue
  if LC_ALL=C grep -nF -- "$em" "$abs" >/dev/null 2>&1; then
    LC_ALL=C grep -nF -- "$em" "$abs" | cut -d: -f1 | while IFS= read -r line; do
      echo "[no-em-dash] $f:$line contains U+2014" >&2
    done
    fail=1
  fi
  if grep -nE -- "$entity_pattern" "$abs" >/dev/null 2>&1; then
    echo "[no-em-dash] $f contains an em dash HTML entity" >&2
    fail=1
  fi
done

if [[ "$fail" -ne 0 ]]; then
  echo "[no-em-dash] FAIL: rewrite with a period, comma, parentheses, or colon." >&2
  exit 1
fi
echo "[no-em-dash] OK (${#files[@]} rule files scanned)"
