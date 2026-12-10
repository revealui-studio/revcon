# Owner approvals for guarded config

Some files can hide secret findings or change what CI checks. A pull request that changes one of them goes red until the owner signs the exact new content. The check is **revcon signed config guard** (workflow `.github/workflows/gitleaks-config-guard.yml`, job id `revcon-signed-config-guard`).

## Guarded paths

- any `.gitleaks*.toml` and any `.gitleaksignore`, in any folder
- everything under `.github/workflows/` and `.github/actions/` (add, change or delete), which includes `ci.yml` and the guard workflow itself
- `.revealui/security/allowed_signers` (the owner key list)
- any file where the pull request adds a line with the gitleaks allow marker

## How the check decides

- It runs on `pull_request_target`, so the workflow, its script and the owner key list always come from the base branch. A pull request cannot change the guard or the key list that judges it.
- It checks out the base only. It fetches `refs/pull/<n>/head` as data (with the base-scoped, read-only token passed through env on that one fetch, then anonymously, then it fails closed) and reads it with `git diff`, `git show` and `git rev-parse`. It never checks out, sources or runs PR code. The only interpreter is python3 parsing fetched workflow files as YAML data with a strict safe loader.
- For each guarded path the PR changes, it takes the blob id at the PR head and rebuilds this statement (one line, ending in a single LF, no other bytes):

  `repo=revealui-studio/revcon path=<path> blob=<blob>`

  A deleted path uses `blob=deleted`.
- It reads `.revealui/security/approvals/<slug>.<blob>.sig` from the PR head and verifies it with `ssh-keygen -Y verify`, principal `revcon-owner`, namespace `revcon-guarded-config`, against `allowed_signers` from the base. `<slug>` is the path with each `/` replaced by `__` and one leading `.` removed, so `.github/workflows/ci.yml` becomes `github__workflows__ci.yml`.
- A signature covers one repo, one path and one content. It cannot be moved to another path, another repo or other content. A rebase or amend with identical content stays green; any content change goes red until it is signed again. The same signatures carry over when test is promoted to main.
- Check-name protection: every workflow file at the PR head is parsed. A file other than the guard that defines a job id or job name equal to the guard's, a job name built from an expression, or a file that does not parse (duplicate keys included) is red, even when it is signed.
- If the base has no key list, the check fails closed.

## The owner key

- One SSH ed25519 key at `~/.ssh/revcon-owner-ed25519` on the owner's laptop (WSL), protected by a passphrase. `allowed_signers` holds only this one public key.
- It is never loaded in ssh-agent, never stored in the vault, and never given to CI, a bot or an App. CI only holds the public key in `allowed_signers`.
- It is never the push-signing key and never a bot or App key.
- Rotation: add the new public key to `allowed_signers` in a pull request, and sign that change with a key that is already in the base list.

## How to sign

From the repo root, after `git add` of the changed guarded files:

```bash
bash .revealui/security/sign-guarded.sh .gitleaks.toml .github/workflows/ci.yml
git add .revealui/security/approvals
```

For a deleted guarded file: `bash .revealui/security/sign-guarded.sh --deleted <path>`.

The script has no network access and prints no secrets. `ssh-keygen` asks for the key passphrase on the terminal. It refuses if the file is not staged, if the key is in ssh-agent, or if the key is the push-signing key.

## First pull request

The pull request that adds this guard cannot be judged by it: `pull_request_target` runs the base copy of the workflows, and the base does not have the guard yet. Its own guarded files are still signed, for the record, and the first change to guarded files after it merges is checked in full.

## Making it binding

Green or red gates a merge only when the check is required. The ruleset needs the required status check `revcon signed config guard` on `test` and `main`, "require branches to be up to date" (strict), and no bypass. That is a separate settings change, made only with the owner's named OK.
