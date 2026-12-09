#!/usr/bin/env bash
# vendor-dot-guard.sh: fail when vendor agent-config paths are not generated
# from .revealui/ (the only source).
#
# Fails on:
#   vendor-path-not-allowed  a vendor path (.claude, .grok, .codex, .cursor,
#                            .gemini, root AGENTS.md / CLAUDE.md, ...) that is
#                            not a generated output and not in allowPaths
#   not-in-manifest          a file inside a generated output that its
#                            manifest does not list (hand-added)
#   sha-mismatch / header-missing / manifest-missing
#                            a generated file edited by hand, or a manifest gap
#   drift                    a fresh regeneration from .revealui differs
#   unpaired-vendor-change   (with --base or --staged) vendor output changed
#                            without a .revealui source change
#
# Usage:
#   bash scripts/vendor-dot-guard.sh --target .                 # full check
#   bash scripts/vendor-dot-guard.sh --target . --base <sha>    # PR pairing
#   bash scripts/vendor-dot-guard.sh --target . --staged        # pre-commit
#
# Exit 0 ok, 1 findings, 2 config or usage error. Never bypass with
# --no-verify: fix the source in .revealui/ and run the sync.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/revealui_sync.py" guard "$@"
