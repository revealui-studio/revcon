<!-- generated from .revealui/content/rules/no-em-dashes.md -->
# No Em Dashes

**Status:** HARDLINE. Owner lock. No exceptions.

## The rule

Never write the em dash character (U+2014) anywhere: rules, skills, docs,
README files, commit messages, PR titles and bodies, issue comments, UI
strings, marketing copy, emails, and agent chat. Its HTML entity forms (the
named `mdash` entity and the numeric 8212 or hex 2014 references) count as
the same character.

When a rule or doc has to name the character, write `em dash (U+2014)`
instead of the character itself.

## Replacement

| Instead of an em dash | Use |
| --- | --- |
| Soft break between two thoughts | A period and a new sentence |
| Light pause | A comma |
| Aside | Parentheses |
| Label, heading, or gloss | A colon |

Do not swap in an en dash (U+2013) or a spaced hyphen as a lookalike for the
same pause.

## How to apply

- Scan every draft for U+2014 before you save, commit, or send it.
- When an edit touches a file that already contains em dashes, remove them as
  part of the change.
- Code identifiers and URLs are unchanged; this is a prose ban.
- Rule trees are gated in CI by `scripts/check-no-em-dash.sh`.
