# Known inconsistencies

- **Mixed C++17/C++20 Release|x64 baseline:** Policy is C++20 first-party and
  C++17 legacy plugins (`AGENTS.md`, `MODERNIZATION.md`). Live MSBuild uses
  the last `<LanguageStandard>` in a `ClCompile` block, so Release|x64 for
  Envy, HashLib, TorrentEnvy, and Unpacker currently compiles as C++17
  (`stdcpp20` then trailing `stdcpp17`). Canonical wording:
  `docs/10_dev/standards.md`. Do not remove those overrides in a docs PR.

- **Protect develop approvals (checked 2026-12-11):** the live ruleset
  (16457466) requires **0** approving reviews. D-028 keeps that live count.
  The committed target `.github/rulesets/protect-develop.desired.json` also
  records **0** and is not applied automatically. `.github/settings.yml`
  still declares classic-protection `required_approving_review_count: 1`;
  that field is not the live merge gate, and the ruleset wins. The nine
  required checks and Code Quality severity **All** match the target. The
  live ruleset has no `copilot_code_review` rule (so no automatic Copilot
  review), where the target declares one with push and draft reviews off.
  Raising the live count is a maintainer ruleset operation. Until then the
  maintainer's review of the final diff and manual squash merge is the human
  gate. A Sourcery automatic approval is not an independent review. Detect
  drift with `python3 .github/scripts/audit-ruleset.py` or
  `gh api repos/Mika3578/Envy/rulesets/16457466 | python3
  .github/scripts/check-agent-config.py --live-ruleset -`. Approver policy
  (D-028): `docs/10_dev/pr-workflow.md` (*Who approves*); Copilot setup:
  `docs/10_dev/devsecops-envy.md`. Copilot UI toggles still to verify by
  hand: *Allow Copilot to approve pull requests*, *Allow Copilot approvals
  to count toward merge requirements*, and a non-blank path allowlist that
  excludes governance paths.

- **Squash commit defaults (checked 2026-12-09):** the repository uses
  `squash_merge_commit_title=COMMIT_OR_PR_TITLE` and
  `squash_merge_commit_message=COMMIT_MESSAGES`; the PR workflow expects
  `PR_TITLE` and a `BLANK` body that the maintainer replaces with the Squash
  Commit Summary. Until the setting changes, paste the summary over the
  generated body at merge time.

- **`needs-human` label (checked 2026-12-09):** declared in
  `.github/settings.yml` and used by `AGENTS.md` for escalation, but absent
  from the repository until the maintainer creates it (or the settings app
  syncs).

- **ED2K/Kad scope:** `ED2K_KAD_GAP_ANALYSIS` is a historical snapshot (routing-table items annotated 2026-09-19 after `KadRoutingTable.h`). `kad2-compatibility-report` covers opcode/format matching plus local routing maintenance. Neither is live interop. Canonical high-level status is `docs/10_dev/status.md`. The gap-analysis `FIREWALLED_REQ`/`RES` TagList/TargetID framing is outdated; eMule/aMule use exact 2-byte port / 4-byte IPv4 (`docs/30_protocols/kad/kad2-compatibility-report.md`).

- **SecureIdent:** January 2026 docs (`modernization-summary.md`, `security-improvements-summary.md`, older CHANGELOG “SecureID version = 3”) contradicted #75. Current code: `ED2K_VERSION_SECUREID = 0`; RSA not implemented. Those historical changelog lines remain as history of a later-reverted advertisement.

- **`docs/DEV_TRACKER.md`:** listed in README historically as the operational dashboard but **gitignored** (`.gitignore`). Session notes belong in `.local/DEV_TRACKER.md`. Committed dashboard: `docs/DEVELOPMENT_PLAN.md` + `docs/10_dev/status.md`.

- **Missing index targets:** `docs/00_index/MASTER_PLAN.md` and `docs/30_protocols/ed2k/ED2K_SEARCH_DIAGNOSTICS.md` were linked but absent; links were removed from the index/ED2K README rather than inventing stub files.

- **Historical `.github/` docs:** Former live copies of roadmap / upgrade summary / modern C++ guide under `.github/` contradicted `docs/10_dev/status.md` (e.g. IPv6 “complete”). The pointer stubs were removed; roadmap and upgrade summary archives live under `docs/10_dev/archive/`, and the modern C++ guide is canonical at `docs/10_dev/modern-cpp-guide.md`. The thin-adapter consolidation made `AGENTS.md` canonical; Copilot/Claude/Cline/Windsurf/Continue instructions defer to it, with tool-specific guidance where needed.

- **EDClient.h comments:** Member `m_bEmSupportsSourceEx2` is commented "Not supported" but SourceEx2 (REQUESTSOURCES2/ANSWERSOURCES2) is implemented in `EDClient.cpp` and advertised; consider updating the comment to "Source Exchange v2".

- **Gnutella `{deflate}` sizing (QueryHit vs G1Packet) — resolved (#119):** Not a functional bug. `CQueryHit::ReadXML` receives a fixed `nXMLSize` that includes a trailing NUL (Shareaza heritage: `{plaintext}` used `nSize - 12` = 11-byte header + NUL; `{deflate}` uses `nSize - 10` = 9-byte marker + NUL). `CG1Packet::ReadXML` measures length until `G1_PACKET_HIT_SEP`/NUL, so `len` already excludes the separator and correctly uses `len - 9`. Keep both arithmetic paths; do not "unify" them.

- **nodes.dat versions:** `CHostCache::ImportNodes` now parses legacy v0 plus new-format v1/v2/v3 via `Envy/KadNodesDat.h` (v3 edition 1 is bootstrap-only / bounded). Remote HTTP `nodes.dat` is still not wired. Canonical note: `docs/10_dev/status.md` and `docs/30_protocols/bootstrap-sources.md`.

- **HostCache DNS-only BT routers:** shipped `DefaultServers.dat` `B` rows are hostnames. `CHostCacheList::Add` keeps `m_pAddress = INADDR_ANY` until a later resolve. The map is a `std::multimap`, so multiple `0.0.0.0` keys coexist; DHT bootstrap walks `m_HostsTime`. Canonical note: `docs/30_protocols/bootstrap-sources.md`. Do not treat this as a reason to hard-code DHT DNS in C++ (D-012).
- **Uploads `MaxPerHost` accept vs enforce counts:** `CUploads::AllowMoreTo` treats `nCount <= MaxPerHost` as OK (so `MaxPerHost+1` uploading+queued can be allowed). `CanUploadFileTo` uses `nCount < MaxPerHost`. `EnforcePerHostLimit` also counts `upsPreQueue`. Documented in `docs/50_user/transfer-settings.md`; engine not changed in the transfer-settings foundation PR.

- **Remote `BindAddress` not socket-bound:** `Settings.Remote.BindAddress` defaults to `127.0.0.1` (`Settings.cpp`) but no listener binds it. HTML Remote is multiplexed on the P2P HTTP accept path (`CUploads::OnAccept` → `CRemote`). When `BindAddress` names localhost only, `AllowLAN` / `AllowWAN` / CIDR rules do not admit non-loopback clients unless `AllowExternal` is set; IPv6 loopback (`::1`) is recognized via the logged client address. Canonical: `docs/20_arch/AUDIT_REMOTE_API_2026-09.md`. Follow-up is a dedicated API port (D-017).

- **`Remote/api-specification.md` vs C++:** The JSON `/api/downloads` family is design-only. `CRemote::PageSwitch` serves `/remote/*` HTML. Do not treat the spec or `envy-modern.js` as a live contract.

- **#90 / PR #243 crash reporter:** `develop` ships Crashpad (`CrashPadHost` + `crashpad_handler.exe` from vcpkg), not BugTrap and not in-process `MiniDumpWriteDump`. Local Visual Studio builds must restore `vcpkg_installed` first (`scripts/bootstrap-vcpkg.cmd`); CI already does. Canonical: `docs/10_dev/crash-reporting.md`, `docs/10_dev/build.md`.
