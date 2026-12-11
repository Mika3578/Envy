# Review digest

Status: active
Last updated: 2026-12-11
Scope: The comment that lists a pull request's unresolved review threads.
Source of truth: `.github/scripts/review-digest.py`, `.github/workflows/review-digest.yml`

## What it does

GitHub's pull request is the source for unresolved review threads. The
**Review digest** workflow can refresh a compact comment for one PR on
demand. It groups the threads as *To treat*, *Nits* and *Outdated*. Use
`--print` to read the live state locally without posting a comment.

```bash
python3 .github/scripts/review-digest.py --pr <N> --print
```

`--print` lists every unresolved thread (resolved ones are only counted) and
writes nothing; it needs a token from
`GITHUB_TOKEN`, `GH_TOKEN` or `gh auth token` with GraphQL access.

## Limits

- Advisory only: it never requests reviews, approves, resolves, merges or
  sets a status. Thread classification is a heuristic; agents still read each
  thread before treating it.
- Thread text is rendered as inert code spans, and mentions and leading slash
  commands get a word joiner, so links, mentions and reviewer commands in
  findings act neither in the rendered digest nor in its raw text.
- A posted digest is a snapshot. Refresh it before relying on its contents,
  or read the current threads directly on GitHub.
- Only comments by `github-actions[bot]` or the repository owner are treated
  as the digest; a pasted marker is ignored.
- The workflow runs the default-branch script. The dispatch token reads
  pull request threads and writes the digest comment through the issue
  comments API. A local `--print` runs the script in your own checkout.
