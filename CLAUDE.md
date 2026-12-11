@AGENTS.md

## Claude Code

- `.claude/skills/` holds pointer stubs to the canonical `.agents/skills/`
  (Claude Code discovers skills only there). Keep both in sync.
- `.claude/rules/` is generated from `.cursor/rules/*.mdc`; edit the `.mdc`
  source and run `python3 .github/scripts/check-agent-config.py --write`.
- `.claude/settings.json` hooks block forbidden git/gh commands and check the
  encoding of every edited file (Cursor loads the same hooks; Codex runs them
  from `.codex/hooks.json`). A block is a repository rule: report it, do not
  work around it.
