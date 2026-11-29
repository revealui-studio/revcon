<!-- generated from .revealui/content/rules/pnpm-only.md -->
# pnpm Only

**Status:** HARDLINE. Owner lock.

## The rule

- pnpm is the only way to reach the npm registry. Never run `npm`, `npx`, or
  `yarn` in a command, script, hook, CI step, doc recipe, or agent session.
- Use the pnpm form instead: `pnpm install`, `pnpm add`, `pnpm run <script>`,
  `pnpm exec <bin>`, `pnpm dlx <pkg>` (replaces `npx`), `pnpm view <pkg>`
  (replaces `npm view`).
- Prefer project-local tools. Do not install globally (`pnpm add -g`) when a
  workspace dev dependency or `pnpm dlx` does the job.
- Publishing follows the repo's release workflow. Agents never publish
  locally.

## Pushing

In a repo whose `package.json` defines a `push` script, push only with
`pnpm push`. Never add `--no-verify`, `HUSKY=0`, or any other hook skip. See
`git.md` for the full push rules.

## When you find npm

If a script, workflow, or doc in the change you are making runs `npm` or
`npx`, convert it to the pnpm form in the same change. If the conversion is
out of scope, record it for the owner instead of copying the npm form forward.
