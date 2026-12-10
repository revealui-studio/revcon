#!/usr/bin/env bash
# Owner approval for guarded config in revealui-studio/revcon.
# Usage (from the repo root, files staged with git add):
#   bash .revealui/security/sign-guarded.sh <path>... [--deleted <path>]...
# For each path it computes the blob id of the staged file (git hash-object, and
# it must equal the index entry), builds the statement
#   repo=revealui-studio/revcon path=<path> blob=<blob>
# (one line, LF), and signs it with the owner key under the namespace
# revcon-guarded-config. The signature is written to
#   .revealui/security/approvals/<slug>.<blob>.sig
# where <slug> is the path with every "/" replaced by "__" and one leading "."
# removed. A deleted path is signed as blob=deleted.
# No network. Nothing secret is printed. The key passphrase is asked by
# ssh-keygen on the terminal. The ssh agent is never used.
set -euo pipefail
REPO_SLUG="revealui-studio/revcon"
NS="revcon-guarded-config"
PRINCIPAL="revcon-owner"
KEY="${REVCON_OWNER_KEY:-$HOME/.ssh/revcon-owner-ed25519}"
APPROVALS_DIR=".revealui/security/approvals"
SIGNERS=".revealui/security/allowed_signers"
# The LEyPa8 push-signing key must never sign approvals.
PUSH_KEY_FPR="SHA256:LEyPa8tfVt/ZNRiUqeBAjlDnyJIGX+B8qoCyuf5IaGI"

slug_of() { local s="${1//\//__}"; printf '%s' "${s#.}"; }
safe_path() { [[ "$1" =~ ^[A-Za-z0-9._/@+-]+$ ]] && [[ "$1" != *..* ]] && [[ "$1" != /* ]]; }

[ "$#" -gt 0 ] || { echo "usage: sign-guarded.sh <path>... [--deleted <path>]..."; exit 2; }
top=$(git rev-parse --show-toplevel) || { echo "NOT_A_REPO"; exit 2; }
cd "$top"
[ -f "$KEY" ] || { echo "KEY_MISSING $KEY (run the keygen-owner step first)"; exit 2; }
fpr=$(ssh-keygen -l -f "$KEY.pub" | awk '{print $2}') || { echo "KEY_PUB_MISSING $KEY.pub"; exit 2; }
[ "$fpr" != "$PUSH_KEY_FPR" ] || { echo "REFUSED: that is the push-signing key, not the owner key"; exit 2; }
agent_fprs=""
if [ -n "${SSH_AUTH_SOCK:-}" ]; then agent_fprs=$(ssh-add -l 2>/dev/null | awk '{print $2}' || true); fi
if grep -qxF "$fpr" <<< "$agent_fprs"; then
  echo "REFUSED: the owner key is loaded in ssh-agent. Remove it (ssh-add -d \"$KEY\") and retry."
  exit 2
fi
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
mkdir -p "$APPROVALS_DIR"

deleted=0
for arg in "$@"; do
  if [ "$arg" = "--deleted" ]; then deleted=1; continue; fi
  p="${arg#./}"
  safe_path "$p" || { echo "UNSAFE_PATH (use plain repo-relative paths)"; exit 2; }
  if [ "$deleted" = 1 ]; then
    deleted=0
    if git cat-file -e ":$p" 2>/dev/null; then echo "NOT_DELETED $p is still in the index"; exit 2; fi
    blob=deleted
  else
    [ -f "$p" ] || { echo "MISSING $p"; exit 2; }
    blob=$(git hash-object -- "$p")
    idx=$(git rev-parse -q --verify ":$p" 2>/dev/null || true)
    [ "$blob" = "$idx" ] || { echo "NOT_STAGED $p: stage it first (git add) so the signed content is what gets committed"; exit 2; }
  fi
  printf 'repo=%s path=%s blob=%s\n' "$REPO_SLUG" "$p" "$blob" > "$TMPD/statement"
  out="$APPROVALS_DIR/$(slug_of "$p").$blob.sig"
  [ ! -e "$out" ] || { echo "EXISTS $out (already signed)"; continue; }
  echo "SIGN $p blob=$blob"
  rm -f "$TMPD/statement.sig"
  env -u SSH_AUTH_SOCK ssh-keygen -q -Y sign -f "$KEY" -n "$NS" "$TMPD/statement"
  if [ -f "$SIGNERS" ]; then
    if ssh-keygen -Y verify -f "$SIGNERS" -I "$PRINCIPAL" -n "$NS" -s "$TMPD/statement.sig" < "$TMPD/statement" > /dev/null 2>&1; then
      echo "VERIFY_OK $out"
    else
      echo "VERIFY_FAIL the new signature for $p does not verify against $SIGNERS (nothing written)"; exit 3
    fi
  fi
  mv "$TMPD/statement.sig" "$out"
done
echo "Done. Stage the new files under $APPROVALS_DIR and commit them with the change."
