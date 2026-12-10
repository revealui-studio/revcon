#!/usr/bin/env bash
# install-vendor-dot-hook.sh: opt-in pre-commit hook that runs the vendor-dot
# guard on staged changes. Nothing installs it automatically.
#
# Usage:
#   bash scripts/install-vendor-dot-hook.sh --target /path/to/repo
#
# What it does, and nothing else:
#   1. Copies .revealui/hooks/pre-commit from this revcon checkout into the
#      target's .revealui/hooks/pre-commit (only if absent or identical).
#   2. Sets the target repo's local core.hooksPath to .revealui/hooks.
# It refuses when core.hooksPath already points somewhere else, or when the
# target has its own active hooks under .git/hooks (they would stop running).
# It never commits, never uses --no-verify, and never edits global config.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REVCON_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$TARGET" ]] || { echo "Error: --target is required" >&2; exit 2; }
TARGET="$(cd "$TARGET" && git rev-parse --show-toplevel)" || { echo "Error: target is not a git repository" >&2; exit 2; }
SRC="$REVCON_ROOT/.revealui/hooks/pre-commit"
DST="$TARGET/.revealui/hooks/pre-commit"
[[ -f "$SRC" && ! -L "$SRC" ]] || { echo "Error: hook source missing: $SRC" >&2; exit 2; }
current="$(git -C "$TARGET" config --local --get core.hooksPath || true)"
if [[ -n "$current" && "$current" != ".revealui/hooks" ]]; then
  echo "HOOK_INSTALL_REFUSED core.hooksPath is already '$current'. Leave it, or remove it yourself first." >&2
  exit 1
fi
gitdir="$(git -C "$TARGET" rev-parse --git-path hooks)"
[[ "$gitdir" == /* ]] || gitdir="$TARGET/$gitdir"
if [[ -d "$gitdir" ]]; then
  active="$(find "$gitdir" -maxdepth 1 -type f ! -name '*.sample' -perm -u+x -print 2>/dev/null | head -n 1)"
  if [[ -n "$active" && -z "$current" ]]; then
    echo "HOOK_INSTALL_REFUSED active hook $active would stop running under core.hooksPath. Move it into .revealui/hooks first." >&2
    exit 1
  fi
fi
if [[ -e "$DST" ]]; then
  if ! cmp -s "$SRC" "$DST"; then
    echo "HOOK_INSTALL_REFUSED $DST exists and differs; not overwriting." >&2
    exit 1
  fi
else
  mkdir -p "$(dirname "$DST")"
  cp "$SRC" "$DST"
  chmod 0755 "$DST"
fi
git -C "$TARGET" config --local core.hooksPath .revealui/hooks
echo "HOOK_INSTALLED $DST (core.hooksPath=.revealui/hooks). Commit .revealui/hooks/pre-commit with your next .revealui change."
