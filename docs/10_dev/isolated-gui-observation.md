# Isolated GUI observation

The advisory workflow `.github/workflows/isolated-gui-observation.yml` builds one exact commit on a GitHub-hosted `windows-2025-vs2026` runner and runs the startup smoke engine from the workflow revision. It exists so a draft branch that does not contain `scripts/test/startup-smoke.ps1` can still be observed without launching Envy on a personal profile.

The workflow is manual (`workflow_dispatch`) and uses `contents: read` only. It does not receive repository secrets. A result is advisory evidence. It is not the maintainer human live test, and it does not apply `stage:live-test`.

Dispatch inputs:

- `target_sha`: full commit SHA to build.
- `pr_number`: optional pull request number stored in the manifest.
- `base_sha`: optional base commit SHA stored in the manifest.

Each run uploads `live-test-evidence.json` with the pull request number, head SHA, base SHA, built SHA, configuration, architecture, runner OS, compiler version, binary SHA-256, workflow run id, EnvyTests summary, GUI scenario results, log and screenshot names, shutdown result, and environment limits. A screenshot is supporting context. It is not proof by itself.

The smoke engine starts a clean profile, waits for `EnvyMainWnd`, checks responsiveness, requires `Envy.log`, closes with `WM_CLOSE`, restarts, and checks persistence. A missing main window, an unresponsive window, a missing mandatory log, or a forced kill is an explicit failure. Screenshots are captured for the first main window and when those failures occur. A black capture is recorded as `NOT_RUN` and does not replace the window checks.

Desktop capture requires both the explicit `-CaptureHostedDesktop` switch
and a GitHub-hosted runner. The manual workflow supplies this switch.
Ordinary startup checks leave capture off. The smoke engine cleans up its
own processes and marked temporary profile. The workflow leaves unrelated
processes and profile directories alone.

The manifest hashes the staged portable executable. A passing scenario
must match that hash, architecture, expected commit and a clean shutdown.
Run `pwsh scripts/test/write-live-evidence.selftest.ps1` to check these
constraints without launching the application.

GitHub exposes a new `workflow_dispatch` workflow in the Actions UI after the workflow file exists on the default branch. Until then, observation of other pull requests stays blocked on that repository setting.
