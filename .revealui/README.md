# `.revealui/` (the only source of agent policy in revcon)

Everything agents read in this repository is written here, by hand, and only here.

| Path | Role |
|---|---|
| `content/rules/` | Fleet rules, copied from `profiles/revealfleet/revealui/rules/` by `link.sh` (copy mode, `.revcon-manifest.json`) |
| `vendors.json` | Propagation map: which vendor outputs are generated, and from which sources |
| `manifests/` | Generated per-vendor manifests (source path, source sha256, output sha256). Do not edit |
| `hooks/pre-commit` | Opt-in pre-commit guard (`scripts/install-vendor-dot-hook.sh`) |

Generated from this tree, never edited by hand:

- `.claude/`, `.grok/`, `.codex/`
- `.github/copilot-instructions.md`
- root `AGENTS.md` and `CLAUDE.md` (short pointers to this file)

To change agent policy: edit the source here (or the revcon profile it is copied from), then run

```bash
./link.sh --target . --mode sync
bash scripts/vendor-dot-guard.sh --target .
```

CI runs the same guard on every pull request. See `docs/vendor-dot-guard.md`.
