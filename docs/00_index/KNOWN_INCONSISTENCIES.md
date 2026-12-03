# Known inconsistencies

- **Mixed C++17/C++20 Release|x64 baseline:** Policy is C++20 first-party and
  C++17 legacy plugins (`AGENTS.md`, `MODERNIZATION.md`). Live MSBuild uses
  the last `<LanguageStandard>` in a `ClCompile` block, so Release|x64 for
  Envy, HashLib, TorrentEnvy, and Unpacker currently compiles as C++17
  (`stdcpp20` then trailing `stdcpp17`). Canonical wording:
  `docs/10_dev/standards.md`. Do not remove those overrides in a docs PR.

- **Protect develop ruleset (re-verified 2026-11-26):** Live API now shows
  **1 required approval** (`required_approving_review_count: 1`, raised from
  **0**, which the 2026-10-07 check had recorded; the 2026-09-20 audit had
  also recorded 1) together with Code Quality severity **All**, Copilot
  `review_on_push` **off**, and draft review **off**. Coverage
  restriction remains **off** (no `Restrict code coverage` rule). Historical
  audit snapshots that recorded `required_approving_review_count: 0`
  / Code Quality `notes` / `review_on_push: false` are retained as history —
  do not treat them as current. Maintainer decision 2026-11-26: the single
  required non-author approval may come from Sourcery (`sourcery-ai[bot]`,
  free for OSS), from a counted GitHub Copilot Code Review approval when
  every changed file matches the repository Copilot path allowlist, or from
  an independent human; privileged governance paths still require an
  independent human approval and must not rely on a bot alone. Repository
  Copilot UI toggles that still
  need manual verification are **Allow Copilot to approve pull requests**,
  **Allow Copilot approvals to count toward merge requirements**, review
  effort **Balanced**, and a **non-blank** path allowlist that excludes
  privileged governance paths (`AGENTS.md`, `.github/**` policy/workflow/
  skill/ruleset/settings paths — see `docs/10_dev/devsecops-envy.md`).
  Do not leave the allowlist blank: that would let Copilot count on
  self-modifying governance PRs.
  Automatic Copilot review on each push is deliberately off in Protect
  develop (`copilot_code_review` enabled, `review_on_push: false`);
  it is not a remaining UI gap. An AI comment/assessment alone is not an
  `APPROVED` review. Amazon Q Developer is being uninstalled (AWS support
  for its GitHub App ends 2027-01-30) and is no longer listed as an active
  reviewer. Sourcery's five-review limit caps **automatic** re-reviews
  (further pushes then report `Skipped`); that is separate from
  dismiss-stale on later pushes. After the cap, re-request with
  `@sourcery-ai review` on the current head when a counted Sourcery
  approval is still needed. See `docs/10_dev/CI_AUDIT_2026-09.md` and
  `docs/10_dev/devsecops-envy.md`.

- **ED2K/Kad scope:** `ED2K_KAD_GAP_ANALYSIS` is a historical snapshot (routing-table items annotated 2026-09-19 after `KadRoutingTable.h`). `kad2-compatibility-report` covers opcode/format matching plus local routing maintenance. Neither is live interop. Canonical high-level status is `docs/10_dev/status.md`. The gap-analysis `FIREWALLED_REQ`/`RES` TagList/TargetID framing is outdated; eMule/aMule use exact 2-byte port / 4-byte IPv4 (`docs/30_protocols/kad/kad2-compatibility-report.md`).

- **SecureIdent:** January 2026 docs (`modernization-summary.md`, `security-improvements-summary.md`, older CHANGELOG “SecureID version = 3”) contradicted #75. Current code: `ED2K_VERSION_SECUREID = 0`; RSA not implemented. Those historical changelog lines remain as history of a later-reverted advertisement.

- **`docs/DEV_TRACKER.md`:** listed in README historically as the operational dashboard but **gitignored** (`.gitignore`). Session notes belong in `.local/DEV_TRACKER.md`. Committed dashboard: `docs/DEVELOPMENT_PLAN.md` + `docs/10_dev/status.md`.

- **Missing index targets:** `docs/00_index/MASTER_PLAN.md` and `docs/30_protocols/ed2k/ED2K_SEARCH_DIAGNOSTICS.md` were linked but absent; links were removed from the index/ED2K README rather than inventing stub files.

- **Historical `.github/` docs:** Former live copies of roadmap / upgrade summary / modern C++ guide under `.github/` contradicted `docs/10_dev/status.md` (e.g. IPv6 “complete”). They are now pointers; archives live under `docs/10_dev/archive/`. AI-rule thin-adapter consolidation is this PR (#293): `AGENTS.md` is canonical; Copilot/Claude/Cline/Windsurf/Continue files are pointers.

- **EDClient.h comments:** Member `m_bEmSupportsSourceEx2` is commented "Not supported" but SourceEx2 (REQUESTSOURCES2/ANSWERSOURCES2) is implemented in `EDClient.cpp` and advertised; consider updating the comment to "Source Exchange v2".

- **Gnutella `{deflate}` sizing (QueryHit vs G1Packet) — resolved (#119):** Not a functional bug. `CQueryHit::ReadXML` receives a fixed `nXMLSize` that includes a trailing NUL (Shareaza heritage: `{plaintext}` used `nSize - 12` = 11-byte header + NUL; `{deflate}` uses `nSize - 10` = 9-byte marker + NUL). `CG1Packet::ReadXML` measures length until `G1_PACKET_HIT_SEP`/NUL, so `len` already excludes the separator and correctly uses `len - 9`. Keep both arithmetic paths; do not "unify" them.

- **nodes.dat versions:** `CHostCache::ImportNodes` now parses legacy v0 plus new-format v1/v2/v3 via `Envy/KadNodesDat.h` (v3 edition 1 is bootstrap-only / bounded). Remote HTTP `nodes.dat` is still not wired. Canonical note: `docs/10_dev/status.md` and `docs/30_protocols/bootstrap-sources.md`.

- **HostCache DNS-only BT routers:** shipped `DefaultServers.dat` `B` rows are hostnames. `CHostCacheList::Add` keeps `m_pAddress = INADDR_ANY` until a later resolve. The map is a `std::multimap`, so multiple `0.0.0.0` keys coexist; DHT bootstrap walks `m_HostsTime`. Canonical note: `docs/30_protocols/bootstrap-sources.md`. Do not treat this as a reason to hard-code DHT DNS in C++ (D-012).
- **Uploads `MaxPerHost` accept vs enforce counts:** `CUploads::AllowMoreTo` treats `nCount <= MaxPerHost` as OK (so `MaxPerHost+1` uploading+queued can be allowed). `CanUploadFileTo` uses `nCount < MaxPerHost`. `EnforcePerHostLimit` also counts `upsPreQueue`. Documented in `docs/50_user/transfer-settings.md`; engine not changed in the transfer-settings foundation PR.

- **Remote `BindAddress` not socket-bound:** `Settings.Remote.BindAddress` defaults to `127.0.0.1` (`Settings.cpp`) but no listener binds it. HTML Remote is multiplexed on the P2P HTTP accept path (`CUploads::OnAccept` → `CRemote`). When `BindAddress` names localhost only, `AllowLAN` / `AllowWAN` / CIDR rules do not admit non-loopback clients unless `AllowExternal` is set; IPv6 loopback (`::1`) is recognized via the logged client address. Canonical: `docs/20_arch/AUDIT_REMOTE_API_2026-09.md`. Follow-up is a dedicated API port (D-017).

- **`Remote/api-specification.md` vs C++:** The JSON `/api/downloads` family is design-only. `CRemote::PageSwitch` serves `/remote/*` HTML. Do not treat the spec or `envy-modern.js` as a live contract.

- **#90 / PR #243 crash reporter:** `develop` ships Crashpad (`CrashPadHost` + `crashpad_handler.exe` from vcpkg), not BugTrap and not in-process `MiniDumpWriteDump`. Local Visual Studio builds must restore `vcpkg_installed` first (`scripts/bootstrap-vcpkg.cmd`); CI already does. Canonical: `docs/10_dev/crash-reporting.md`, `docs/10_dev/build.md`.
