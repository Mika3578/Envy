# Changelog fragments

PRs do not edit `CHANGELOG.md` (every PR touching it conflicts with every
other). Add one fragment per user-visible change instead:

    changelog.d/<PR-or-issue>.<category>.md

`category` is one of `added`, `changed`, `fixed`, `security`, `removed`.
The file holds a single entry in the existing style, without the leading
`- `:

    **Kad bootstrap rotation (#462)** - Rotate candidates with bounded retries.

At release time the maintainer runs
`python .github/scripts/compile-changelog.py`, which inserts the fragments at
the top of each matching category under `## [Unreleased]` of `CHANGELOG.md`
and deletes them. Use `--dry-run` to preview. Entries already in
`CHANGELOG.md` stay as they are. `AGENTS.md` requires a fragment for every
user-visible change; edit `## [Unreleased]` directly only at release-compile
time, never from a PR.

Exception (metadata only): the Keep a Changelog format URL/version line at the top of `CHANGELOG.md` (for example bumping `1.0.0` → `1.1.0`) may be updated in a dedicated policy PR. Do not use that exception for Unreleased entries or any user-visible bullet — those stay as fragments.
