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
  `|`, because Grok 1.0.44 ran `V=x; $V` and
  `cd d && $V` live when only the segment rule was present.
  The same holds for forms Grok cannot split into segments: 1.0.44 ran
  `true & $V`, `( $V )`, `{ $V; }`, `if true; then $V; fi`,
  `for i in 1; do $V; done`, `! $V` and `case x in x) $V;; esac` live, so the
  raw command is also matched for a `$` right after `&`, `(`, `{`, `then`,
  `do`, `else`, `!` and a `)` case label. 1.0.92 refused all of them as
  uncheckable even before these rules.
  Over-match: a word ending in `time`, `exec`, `command`, `then`, `do` or
  `else` right before a `$` argument (`echo runtime $x`), a `$` right after
  `(`, `{` or `&` (`awk '{ $1 = "" }'`, `echo $(($x + 1))`), a word `in`
  followed later by `) $`, and a regex such as `'a|$'`, are denied too;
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
`dirty-checkout` (no branch switch on a dirty working tree). Each is one
literal shell command, with no `$` anywhere:

    [ -x /usr/local/lib/revkit/hooks/revkit-guard ] || { printf ... >&2; exit 2; }; /usr/local/lib/revkit/hooks/revkit-guard nonukes || exit 2

(`dirty-checkout` for the second; the full text is in the template). Hooks
from the root-owned `/etc/grok` layer are enforced: Grok shows them as
`[policy]`, and the agent cannot disable them or remove their source.

- One runtime: `guards/revkit-guard` in this repo is the single source of the
  wrapper, installed root-owned at `/usr/local/lib/revkit/hooks/revkit-guard`.
  The hook templates elsewhere in revcon call the same path in the same form.
- No `$`: Grok expands `$NAME` and `${NAME}` in a hook command from its own
  environment, and 1.0.92 refuses a command it cannot check. All variables
  live inside the wrapper.
- Fail closed: Grok blocks only on exit 2. The command exits 2 when the
  wrapper is missing or not executable, and `|| exit 2` turns any other
  wrapper failure into a block. The wrapper re-runs itself under `env -i`
  with `PATH=/usr/bin:/bin`, so `NODE_OPTIONS`, `NODE_PATH`, `LD_*`,
  `GIT_DIR` and `ALLOW_DIRTY_CHECKOUT` never reach node (live on 1.0.92, the
  earlier direct form let `NODE_OPTIONS=--require=<file>` and
  `ALLOW_DIRTY_CHECKOUT=1` turn a deny into an allow). It then checks that
  `/`, `/usr`, `/usr/local`, `/usr/local/lib`, the revkit dir and its `hooks`
  and `bin` are root-owned and not group or other writable, that the helper
  is a non-empty root-owned file and that `bin/node` is a real root-owned
  executable, and runs the helper under `timeout -k 1 6`. Exit 0 allows, 2
  blocks, anything else (crash, signal, timeout, odd exit) blocks.
- The hook `timeout` is 15 seconds, above the wrapper's 6 seconds plus 1
  second kill grace, so the wrapper answers before Grok gives up (a Grok
  timeout lets the call through).
- The round 5 form (`/usr/bin/env -i ... node guard-runner.js` through
  `args`) failed open: with node missing env exits 127, with the runner
  missing node exits 1. The installer and the test reject it.
- Installer manifest (revkit `install-grok-policy.sh`, one list for
  `--install-hooks` and `--check`, everything root:root, no symlinks): the
  revkit dir, `hooks` and `bin` 0755; `hooks/revkit-guard` 0755;
  `hooks/nonukes.js` and `hooks/dirty-checkout-guard.js` 0644; `bin/node`
  0755, a real ELF copy; parents `/`, `/usr`, `/usr/local`, `/usr/local/lib`
  root-owned and not group or other writable; `/usr/bin/env`, `/bin/sh`,
  `/usr/bin/find`, `/usr/bin/timeout` root-owned with each symlink hop
  checked. `--check` fails (exit 1, "enforced hooks inactive") on any
  difference, exact modes included. `--install-hooks` is pinned by a
  manifest sha256 over the three hook files and by `--expect-node-sha256`,
  and refuses a `--node` source outside a root-owned chain (an nvm, fnm or
  other user-owned node).
- Live (round 6), Grok 1.0.44 and 1.0.92 both ran these literal hooks from a
  simulated `/etc/grok`. The earlier args forms (rounds 4 and 5) did not run
  on 1.0.44, which let the dirty checkout cases through. The installer keeps
  1.0.92 as the reviewed floor: `--check`
  also fails with "enforced hooks inactive" when any Grok binary in use (the
  one on `PATH`, `~/.grok/bin/grok`, and the agent runtime's pinned grok) is
  older than 1.0.92. A binary outside a root-owned chain is not run at all
  (a script could print any version) unless pinned with
  `--expect-grok-sha256`, so a user-owned `~/.grok/bin/grok` fails the check
  until it is pinned or replaced by a root-owned copy.
- Residual risk: Grok runs a command hook through a shell. If Grok is
  launched with a `PATH` the launching account controls and resolves `sh`
  from it, a fake `sh` could exit 0 before the wrapper runs. The root-owned
  `/etc/grok` files, the wrapper and the helpers are unaffected; the defense
  is launching Grok with a fixed system `PATH`.
- `failClosed` is not set: the command maps every failure to exit 2 itself.
- `allow_managed_hooks_only = true` (only enforced hooks run) is a later step
  and is not set now. The installer refuses it until then.
- The installer and the test accept exactly these two hooks and nothing
  else, types included (a `timeout` of `15.0` or `10` is refused).
- Owner steps before the hooks count: bind the agent runtime's grok to 1.0.92
  or later through its accepted updater, land `dirty-checkout-guard.js` on the
  hooks repo for review, then run `--install-hooks` with the reviewed manifest
  sha256.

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

- With Bash deny rules present, Grok 1.0.92 asks for approval for a command
  it cannot split into simple segments (for example `$(...)` or a subshell),
  and a headless run refuses it. 1.0.44 runs such commands unless a raw rule
  matches, which is why the variable rules above match the raw command too.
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
Of 120 sample commands (100 must-deny, 20 must-run, 15 of the deny cases
the unsplittable forms above), with `revkit-guard`, node and the hook
scripts in place (round 6, the literal hook form): 1.0.92 denied all 100
(95 by a rule, 5 by the enforced hooks) and ran 18 of 20; `echo $HOME` and
`ls -la $TMPDIR` were refused as uncheckable (not denied by a rule). 1.0.44
denied all 100 the same way (95 by a rule, 5 by the hooks) and ran all 20.
A clean-tree branch switch ran, and the dirty-tree switch stayed denied with
`NODE_OPTIONS=--require=<file that exits 0>` or `ALLOW_DIRTY_CHECKOUT=1`
exported, on both versions. With the wrapper, node or the helper removed,
or the helper hanging or crashing, every shell call was denied; the
unmodified wrapper inside the namespace (where `/` is not owned by the
mapped root) denied every call too. The Read and grep tools still read
`/usr/local/lib/revkit` on both versions. An
empty policy let `npm`, `vercel` and `echo $HOME` run. Privilege commands
were proven against harmless stubs bind-mounted over the real binaries;
the real ones never ran.
