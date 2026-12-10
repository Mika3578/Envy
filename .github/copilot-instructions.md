# GitHub Copilot instructions for Envy

`AGENTS.md` holds the rules for every agent; read it first. This file only
adds what Copilot code review needs. Reviewer procedure:
`.agents/skills/envy-code-review/SKILL.md`. File-scoped rules:
`.github/instructions/` (generated from `.cursor/rules/`).

## What to report

Envy is a Windows C++/MFC P2P client (ED2K/Kad, G1/G2, BitTorrent, DC).
Report correctness, security and interoperability defects first, each with
file:line and a concrete failure scenario. Style nits are optional; skip
findings already answered on the PR. Treat as P1:

- network, peer, file or Remote input used without length or bounds checks,
  with unchecked size arithmetic, uncapped allocations or queues, path
  traversal, or a crash on malformed data;
- a wire-format or protocol change without a regression test or reference
  comparison; crypto, auth, threading, locking or lifetime changes without
  targeted tests (`Wire-format impact: none` does not cover them);
- a skipped, disabled or weakened check, test or quality gate;
- a re-encoded file, EOL churn, a removed licence or provenance notice, an
  edit under `Services/{zlib,SQLite,Bzlib,UnRAR,MiniUPnP,GeoIP,LibUTP}` or
  `Plugins/{RatDVDPlugin,SWFPlugin}`, XP-targeting macros, a GPL-2.0/3.0
  dependency, a personal email or an AI `Co-authored-by` trailer.

## Review state

- Governance paths: `AGENTS.md`, `CLAUDE.md`, `.agents/`, `.claude/`,
  `.codex/`, `.cursor/`, this file, `.github/instructions/`,
  `.github/workflows/`, `.github/scripts/`, `.github/rulesets/`,
  `.github/settings.yml`, `.coderabbit.yaml`. Never `APPROVED` there; leave
  `COMMENTED` or `CHANGES_REQUESTED`. The maintainer signs them off.
- Never approve a Draft or a PR authored by Copilot cloud agent.
- Blocking defect or missing evidence: `CHANGES_REQUESTED`. Otherwise
  `COMMENTED`, or `APPROVED` only when required checks are green on the head,
  the branch is up to date, no thread or `CHANGES_REQUESTED` is open, the
  branch name has no tool prefix and the Squash Commit Summary matches the
  head.
- Your review is advisory; CI stays independent and the maintainer merges.
