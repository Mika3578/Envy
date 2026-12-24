# Isolated GUI evidence

Use `scripts/test/write-live-evidence.ps1` on a directory of completed
startup smoke reports. Supply the actual candidate, base and built commit IDs,
configuration, architecture and binary path. A passing scenario requires the
expected full candidate SHA, a matching built SHA, platform, binary digest and
successful shutdown. Missing reports remain untested. The writer copies
neither logs nor image contents.

The optional `scripts/test/save-failed-window.ps1` helper is for an isolated
GitHub-hosted Windows runner with a disposable profile. From the smoke engine,
call it only for a failed scenario, before teardown, with the Envy process ID,
binary path, existing report directory and a short label. Add its returned
basename to that report's screenshots array. Bound the caller's wait with a
separate process timeout because a hung application may block PrintWindow.
If the window is unavailable, record that fact and keep the original failure.
The helper never falls back to capturing the desktop.

Keep reports and screenshots private until reviewed for personal data.
This change does not enable any workflow or upload. Wire the helpers into
the startup smoke engine after its review. Automated observations do not
replace the maintainer's live test.

Run `pwsh -File scripts/test/write-live-evidence.selftest.ps1` to check the
writer and the local capture refusal without opening any window.
