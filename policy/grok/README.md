# Grok Build machine policy

`requirements.toml` here is the source for the machine-wide Grok Build policy
installed at `/etc/grok/requirements.toml`. It applies to every account on the
machine, including the locked-down agent account that launcher sessions run
as, because Grok Build reads the root-owned `/etc/grok` layer for every user.
It also applies to the owner's own interactive `grok`, by design.

## What it does

It adds deny rules and two enforced hooks, nothing else. Deny beats ask and allow from every other layer
(user config, project config, Claude-compatible settings), and always-approve
does not skip deny rules. It blocks, for agent shell commands:

- npm and npx in any form (pnpm only)
- hook skips: `--no-verify` and its abbreviations, `HUSKY=` in any form,
  `git commit -n` (clusters up to three letters), any `core.hooksPath`
  mention, and `GIT_CONFIG_*` environment overrides
- force-push, including `--force-with-lease`, `-f` clusters, `+refspec`,
  `--mirror` and abbreviations; direct pushes naming `main` or `test`
- every rebase form, including `git pull --rebase`
- working-tree destroyers: `git reset --hard`, `git checkout -f` or `-- .`,
  `git restore .`, `git clean`, `git stash drop|clear`, `git switch -f` or
  `--discard-changes`
- agent merges: `gh pr merge`, gh aliases and extensions, the REST merge
  endpoints with any client (gh, curl), GraphQL merge mutations and GraphQL
  queries read from a file
- every Vercel CLI call (`vercel`, `vc`, through pnpm, npx, a bin path, or
  its JS run directly from `node_modules/vercel` or the `.pnpm` store).
  Vercel reads go through the Vercel MCP read tools instead.
- every Fly CLI call (`fly`, `flyctl`) and Railway CLI call
- Neon CLI deletes, branch reset and restore, credentialed connection
  strings (`connection-string`, alias `cs`), IP allowlist and VPC changes
- `revvault get` (secrets reach a session through the launcher only)
- any shell command that names `/usr/local/lib/revkit` (the root-owned
  launcher helpers, enforced hook scripts and their node) or
  `.local/share/revealui/hooks` (the hook helper copies), reads included
- privilege escalation: `sudo`, `sudoedit`, `doas`, `pkexec`, `run0` and
  `su`, bare or with arguments, after `env`, `VAR=value` or `timeout`, after
  `command`, `exec`, `nohup`, `time` or `xargs`, by absolute path, inside
  `bash -c` or `sh -c`, and in `$(...)` or backticks; `busybox su`; plus
  `eval`
- a variable as the command name (`V=vercel; $V --prod`, `S=sudo; $S id`):
  any command, or `exec`, `command`, `nohup`, `time` or `xargs` argument,
  that starts with `$`. Grok never expands values for matching, so without
  this a variable would hide the real command from every other rule.
  The raw command is also matched for a `$` right after `;`, `&&`, `||` or
  `|`, because Grok 1.0.44 (rfg's pin) ran `V=x; $V` and
  `cd d && $V` live when only the segment rule was present.
  Over-match: a word ending in `time`, `exec` or `command` right before a `$`
  argument (`echo runtime $x`), and a regex such as `'a|$'`, are denied too;
  `echo $HOME` is not matched by any rule. Grok 1.0.92 still refuses, in a
  headless run, any command it cannot check because a variable is expanded
  (`echo $HOME` included) once any Bash deny rule is present; with an empty
  policy it runs. 1.0.44 runs it.

High-value rules start with `*` so they match anywhere in a command. That
covers absolute paths and wrappers the matcher does not peel (`command`,
`exec`, `xargs`, `nohup`, `time`). The cost is that a command which only
mentions one of these words in an argument or a commit message is denied
too. That is accepted.

The privilege rules need a space, `/`, quote or `(` right before the name.
So a word that only contains it still runs (`echo pseudocode`,
`rg sudoers docs`, `git log --grep=sudoers`, `ls subdir`), while the bare word
as its own argument is denied (`rg sudo docs`, `git commit -m "drop sudo"`).
The matcher has no word-boundary syntax, so that over-match cannot be
narrowed further. A path ending in `/su` (`ls /tmp/su`) is denied too.

## Enforced hooks

Two PreToolUse hooks on the shell tool, `nonukes` (no `--no-verify`, force
push, push to `test` or `main`, `core.hooksPath=/dev/null`) and
`dirty-checkout-guard` (no branch switch on a dirty working tree). They run
`/usr/local/lib/revkit/bin/node` on `/usr/local/lib/revkit/hooks/nonukes.js`
and `dirty-checkout-guard.js`. Hooks from the root-owned `/etc/grok` layer are
enforced: Grok shows them as `[policy]`, and the agent cannot disable them or
remove their source.

- The scripts and node must be installed root-owned at those paths before the
  hooks do anything. A hook that cannot run lets the call through.
  `failClosed` is not set, because it would also deny every call the hook
  allows with empty output.
- `allow_managed_hooks_only = true` (only enforced hooks run) is a later step
  and is not set now. The installer refuses it until then.
- The installer accepts exactly these two hooks and nothing else.
- Live: Grok 1.0.92 ran both hooks from a simulated `/etc/grok` and denied
  `git commit --no-verify`, `git commit -n`, `git switch -c` and
  `git checkout -b` on a dirty tree. Grok 1.0.44 did not run them, so on
  1.0.44 only the deny rules apply.

## A speed bump, not a boundary

Shell deny rules stop the common spellings an agent reaches for. They do not
stop script indirection (`python -c`, `node -e`, a script the agent writes,
a `package.json` script), and they do not see MCP tools. The real boundaries
are:

- branch rulesets on GitHub (owner review, signed commits, merge in the web UI)
- token scopes on the agent account (no merge or admin rights)
- no sudo for the agent account
- vault custody (secrets reach a session only through the launcher)

## MCP tools are not covered

Rules here are `Bash(...)` rules and match only Grok's shell tool. An MCP
tool that merges a PR (for example a GitHub MCP merge tool), deploys,
promotes, or changes env (for example Vercel MCP write tools) is not stopped
by this policy. That is a separate fix: `MCPTool(server__tool)` deny rules in
this file, with exact server names from `grok inspect --json` on the agent
account, plus installer validator support for them.

## Not done here, and why

- `Edit(**/.git/config)`, `Edit(**/.git/hooks/**)`, `Edit(**/.gitconfig)`:
  with any Read or Edit deny rule present, Grok refuses in headless runs (and
  prompts interactively for) every shell command whose touched files it
  cannot tell, such as `rg` or `grep -r`. That would break normal agent work,
  so this needs a PreToolUse hook instead.
- `Edit(...)` and `Write(...)` denies on `/usr/local/lib/revkit/**` and
  `~/.local/share/revealui/hooks/**`: they work (live, 1.0.44 and 1.0.92), but
  on 1.0.92 any one of them made headless `rg` and `grep -r` over the working
  tree refuse to run. Left out. The shell denies above, root ownership of
  `/usr/local/lib/revkit`, and the enforced hooks cover these paths instead.
  The Read tool and the grep tool stay allowed on both paths.
- `git commit -n` clusters longer than three letters (`-avsn`): globs cannot
  match them without denying ordinary messages. Hook.
- A plain `git push` with no refspec while on `main` or `test`: not visible
  to a rule. Branch rulesets cover it.
- A variable command word right after a newline in a multi-line command
  (`V=x` then `$V` on the next line): a rule cannot hold a newline (the
  installer and the test accept single-line rules only). Not live-tested.
  Same class as `python -c`: deliberate evasion that only the real
  boundaries stop.

## Format source

Grok Build 1.0.92 user guide, shipped with the CLI and extracted to
`~/.grok/docs/user-guide/` on launch:

- `26-config-reference.md`, "How to configure" and "requirements.toml":
  `/etc/grok/requirements.toml` is the admin layer, and `permission.deny`
  is accepted there (Requirements column `yes`).
- `22-permissions-and-safety.md`, "Configuring Permissions" and "Bash Rules":
  compact `deny = ["Bash(...)"]` form, deny > ask > allow across all sources,
  prefix or glob matching, segment and `bash -c` checks.
- `10-hooks.md`, "Hooks in Config Files", "Enforced hooks" and "Allow only
  managed hooks": `[[hooks.PreToolUse]]` in `/etc/grok/requirements.toml`,
  enforced from the root-owned layer; `args` runs the program without a shell.

## Install and check

The installer lives in revkit: `scripts/install-grok-policy.sh`. It reads this
file from a reviewed remote-tracking ref (default `refs/remotes/origin/test`),
validates it, requires the reviewed sha256 for an install, and writes it
root-owned 0644. It is idempotent and has a check mode that needs no root.

## Other limits

- With Bash deny rules present, a command Grok cannot split into simple
  segments (for example `$(...)` or a subshell) asks for approval, and a
  headless run refuses it.
- Only the root-owned `/etc/grok/requirements.toml` is enforced. A copy
  placed by hand at `$GROK_HOME/requirements.toml` sits in the signed-cache
  slot: `grok inspect` lists its rules, but tool calls are not denied unless
  the file matches the signature the deployment sync wrote. Seen with 1.0.44
  and 1.0.92. Do not test or install the policy there.

## Test

`python3 test/grok-policy.test.py` checks structure (tighten only), runs a
local model of the documented matching rules over deny and pass cases, and
checks for em and en dashes. The authoritative check is a live session after
install.

Live check before install: Grok 1.0.44 and 1.0.92 ran headless against a local
stand-in model, with this file at a simulated `/etc/grok` (unprivileged user and
mount namespace with an overlay on `/etc`; the real `/etc` is not written).
Of 104 sample commands (85 must-deny, 19 must-run), with the hook scripts
in place under a simulated `/usr/local/lib/revkit`: 1.0.92 denied all 85 (80
by a rule, 5 by the enforced hooks) and ran 17 of 19; `echo $HOME` and
`ls -la $TMPDIR` were refused as uncheckable (not denied by a rule). 1.0.44
denied 83 by a rule and ran all 19; the 2 it let through are the dirty
checkout cases, because 1.0.44 does not run the `/etc/grok` hooks. The Read
and grep tools still read `/usr/local/lib/revkit` on both versions. An
empty policy let `npm`, `vercel` and `echo $HOME` run. Privilege commands
were proven against harmless stubs bind-mounted over the real binaries;
the real ones never ran.
