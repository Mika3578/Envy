# Version changes through a draft pull request

Use PowerShell 7 or later. Run **Version Management** manually to preview a
change against the current `develop`. The workflow runs offline fixture tests,
checks the Windows resource metadata and reports the version and source commit.
It has read-only repository access. No version, commit or tag is published.

## Prepare a draft locally

Start from the reviewed `origin/develop` commit in a clean worktree.
Use a functional branch name such as `chore/bump-version-preview`.

```powershell
pwsh -File scripts/bump-version.ps1 -Type prerelease -PreReleaseLabel preview -UpdateFiles
git diff -- version.json Envy/Envy.rc CHANGELOG.md
```

Choose `patch`, `minor` or `major` to start a new release counter at 1.
Use `prerelease` to increment a label, or `final` to promote an existing
prerelease. The counter advances independently of the commit count.
The wrapper checks the intended tag with `scripts/release/verify-version.ps1`
when updating project files. Without `-UpdateFiles` only version.json is changed.
Use `pwsh -File scripts/bump-version.ps1 -Interactive` for prompts.

Review the changelog heading, compile pending fragments using the release
procedure and replace any placeholder date before review. Verify the resulting
diff and keep unrelated files out of the signed commit. Use the configured
Git signing identity and hooks to commit and push only the work branch.
Open a draft with `gh pr create --draft --base develop` using the repository
template. Include the tested commit, metadata verification and packaging plan.
After review, follow [deployment](../docs/DEPLOYMENT.md) for the separate
tag and release steps.

Run `python scripts/test_version_bump.py` for isolated tests. No project
version files are modified by these tests.
