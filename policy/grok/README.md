# Grok Build machine policy

`requirements.toml` here is the source for the machine-wide Grok Build policy
installed at `/etc/grok/requirements.toml`. It applies to every account on the
machine, including the locked-down agent account that launcher sessions run
as, because Grok Build reads the root-owned `/etc/grok` layer for every user.

## What it does

It adds deny rules only. Deny beats ask and allow from every other layer
(user config, project config, Claude-compatible settings), and always-approve
does not skip deny rules. It blocks, for agent shell commands:

- npm and npx in any form (pnpm only)
- hook skips: `--no-verify`, `HUSKY=0`, `git commit -n`, `core.hooksPath` overrides
- force-push, including `--force-with-lease`, `+refspec` and `--mirror`
- every rebase form, including `git pull --rebase`
- agent merges through `gh pr merge` or the merge API
- hosting env changes and deploys
- `revvault get` (secrets reach a session through the launcher only)
- `sudo`

## Format source

Grok Build 1.0.92 user guide, shipped with the CLI and extracted to
`~/.grok/docs/user-guide/` on launch:

- `26-config-reference.md`, "How to configure" and "requirements.toml":
  `/etc/grok/requirements.toml` is the admin layer, and `permission.deny`
  is accepted there (Requirements column `yes`).
- `22-permissions-and-safety.md`, "Configuring Permissions" and "Bash Rules":
  compact `deny = ["Bash(...)"]` form, deny > ask > allow across all sources,
  prefix or glob matching, segment and `bash -c` checks.

## Install and check

The installer lives in revkit: `scripts/install-grok-policy.sh`. It reads this
file from a reviewed git ref (default `origin/test`), validates it, and writes
it root-owned 0644. It is idempotent and has a check mode that needs no root.

## Limits

- Rules match the commands Grok runs through its shell tool. A script that
  calls npm internally is not seen.
- Grok cannot tell whether a branch was pushed, so all rebases are denied.
- A bare `vercel` with no subcommand also deploys. A prefix rule for it would
  block every `vercel` command, so it is not listed here.
- With Bash deny rules present, a command Grok cannot split into simple
  segments (for example `$(...)` or a subshell) asks for approval, and a
  headless run refuses it.

## Test

`python3 test/grok-policy.test.py` checks structure (tighten only), runs a
local model of the documented matching rules over deny and pass cases, and
checks for em dashes. The authoritative check is a live session after install.
