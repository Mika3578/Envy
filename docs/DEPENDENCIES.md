# Dependency Register (Initial Seed)

> Status: **Incomplete baseline**. This is a starting register, not a full audited SBOM.
> Portability lens added 2026-09-18 (`docs/20_arch/PORTABILITY_PLAN.md`). No dependency replacements in that foundations work.
> Committed binaries (DLL/EXE/LIB/ZIP) with SHA-256 and provenance: [`40_quality/security/third-party-binaries.md`](40_quality/security/third-party-binaries.md).

| Dependency / Component | Location | Purpose | Portability | Owner / Status | Risk | Update Strategy | Notes |
|---|---|---|---|---|---|---|---|
| HashLib (in-repo) | `HashLib/` | Hashing primitives used by core/tests | **Portable candidate** (CMake path exists) | Owner TBD / Active | Medium | Manual review + targeted tests | Prefer multi-compiler builds (MSVC/Clang/GCC) without MFC |
| SQLite (vendored + vcpkg) | `Services/` / vcpkg | Data persistence | Portable | Owner TBD / Active | Medium | Periodic vendor sync + CVE review | Confirm exact version mapping in follow-up PR (#83) |
| zlib (vendored + vcpkg) | `Services/` / vcpkg | Compression support | Portable | Owner TBD / Active | Medium | Periodic vendor sync + CVE review | Common attack surface in parser/decompression flows |
| bzip2 (vendored + vcpkg) | `Services/Bzlib` / vcpkg | Compression | Portable | Owner TBD / Active | Medium | Vendored MSVC project sync to Sourceware releases + CVE review | Authoritative app build uses `Services/Bzlib` **1.0.8** (13-Jul-2019). Provenance in `Services/Bzlib/Version.txt`; official archive SHA-256 `ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269`. Root `vcpkg.json` still lists `bzip2` separately (#83); it does not replace this DLL. |
| OpenSSL (vcpkg) | vcpkg | Crypto (planned for new core paths) | Portable | Owner TBD / Planned | Medium | vcpkg + CVE review | No current Envy source or build target consumes OpenSSL |
| MiniUPnP (vendored) | `Services/MiniUPnP` | NAT traversal / port mapping | Mostly portable C; OS glue is platform-specific | Owner TBD / Active | Medium | Vendored sync to MiniUPnPc releases + outstanding absolute SSDP receive-loop and HTTP description timeout bounding (D-009 / #142; duplicate SSDP replies still extend the receive phase); not vcpkg-only for now | Authoritative app build uses `Services/MiniUPnP` **2.3.5** (16-Nov-2026, API 21). Provenance in `Services/MiniUPnP/Version.txt`; official archive SHA-256 `b9a1e57233216c5f62572de6d628e73e910f50cdb71e9c0eb89b169ce154d256`. Windows firewall/NAT integration stays in platform layer |
| UnRAR (vendored) | `Services/UnRAR` (DLL source, `RAR_NOCRYPT`) | RAR extraction via the RARBuilder plugin (load only the architecture-matching DLL adjacent to the plugin) | Mixed | Owner TBD / Active | High | Security-first updates with regression tests | Refreshed to RARLAB `unrarsrc-7.3.2.tar.gz` in #399 (carries the 2025 symlink/path-traversal hardening; upstream supersedes any earlier in-tree mitigation). `Plugins/RARBuilder` ships `Unrar.dll`/`Unrar64.dll` rebuilt from this tree (7.30.2); the four exported functions the plugin resolves keep their signatures, and RARBuilder sets `ROADOF_SHARED` because shared archive opening is opt-in since 7.x (see `Services/UnRAR/Version.txt`). EnvyTests `tests/modules/test_unrar_dll_smoke.cpp` loads the shipped DLL and checks open/list, extraction, CRC rejection and `..\` path containment on synthetic RAR 1.5 archives; symlink and reparse-point entries are not covered. |
| LibGFL (XnView) | `Services/LibGFL` + GFL plugins | Legacy image decode | Windows binary | **Not redistributed** in Preview 2 (#404) | High (license) | Drop from installer/portable; replace later | Header: commercial use not authorized without agreement |
| LibUTP (vendored) | `Services/LibUTP` | uTP transport (unused by Envy yet) | Portable C candidate | Owner TBD / Unused | Medium | Leave until BT uTP work (#88) | Not wired |
| BugTrap (removed) | *(deleted `Services/BugTrap`)* | Replaced by Crashpad (#90 / D-017) | Windows-only (not EnvyCore) | Removed | — | Do not reintroduce | See `docs/10_dev/crash-reporting.md` |
| Crashpad | vcpkg `crashpad` (`platform: windows & x86` only) | Win32 legacy out-of-process capture (`crashpad_handler.exe`) | Win32 Stage A only | Active (Win32) | Medium | Crash Probe Win32 matrix | Apache-2.0; local DB; upload off |
| BugSplat 8.0.0 | `ThirdParty/BugSplat` (official native SDK slice) | x64 crash dialog + optional backend upload | Windows x64 only | Active (x64) | Medium | `tools/bugsplat-mt-probe`, import script | Proprietary SDK; verify redistribution per imported version |
| MFC / ATL / Win32 | system / VS | UI + historical app coupling | **Windows-only** | Active product UI | High for portability | Keep for Windows frontend; ban from **new** EnvyCore APIs (D-013) | Not removed; not a portable core dependency |
| GeoIP data | `Data/` | Geo lookup data | OS-agnostic data | Active | Low | Data refresh process | Access via filesystem platform API |
| gtest (vcpkg feature) | vcpkg `tests` feature | Unit tests | Portable | Owner TBD / Unused | Low | Remove unused feature or wire tests to gtest | Current `tests/` uses the in-repo `TestSuite` framework |

## Portability classes (how to read the column)

| Class | Meaning |
| --- | --- |
| Portable / portable candidate | Can live under EnvyCore or tests without Windows SDK/MFC |
| Windows-only | Stays on Windows frontend or Windows platform adapter |
| Needs abstraction | Usable long-term only behind a platform interface |
| Vendored vs vcpkg | Prefer vcpkg for new portable deps when license-clean (AGENTS.md: no GPL-2/3); MiniUPnP remains vendored for the NAT track (D-009) |

## Follow-up Required
- Assign explicit owners for top dependencies.
- Add exact version identifiers and upstream source links.
- Add update cadence and validation checklist per dependency.
- When non-Windows CI starts, extend `vcpkg.json` `supports` only for packages actually built off Windows (separate PR).
- Keep `vcpkg.json` `version-string` in sync with `version.json` at each version bump (`scripts/auto-version.ps1` does not own it; the manifest version is informational for the vcpkg registry and is not read by the build).
