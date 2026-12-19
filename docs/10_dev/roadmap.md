# Envy Development Roadmap

Status: active
Last updated: 2026-12-19
Scope: Technical itemization of Envy modernization. Strategic sequence is `docs/DEVELOPMENT_PLAN.md`.
Source of truth: `docs/10_dev/status.md` for current vs planned; `docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md` for external projects.
Portability foundations: `docs/20_arch/PORTABILITY_PLAN.md` (Linux/macOS = **planned**, not supported).

**Based on:** Envy code plus reference clients (eMule Community, aMule, and others listed below). Optional ignored checkouts: `Examples/References/` (`tools/references/`).

Canonical context: strategic plan in `docs/DEVELOPMENT_PLAN.md`; status matrix in `docs/10_dev/status.md`. Session notes: `.local/DEV_TRACKER.md` (gitignored).

Priorities here must match DEVELOPMENT_PLAN: **P0 ED2K/Kad interop → P0/P1 RSA SecureIdent → P1 IPv6 and core/UI/headless → P1/P2 BitTorrent → P2 DHT research → P3 Kad6**. Envy stays multi-network. Cross-OS work rides on the core/headless track and must not claim support early.

Within P0, prefer this near-term order (aligned with comparative gap analysis): keep Hello honesty → finish Buddy / `REASKCALLBACKTCP` → collect live evidence (`#160`) → then RSA SecureIdent / AICH C2C. Do not auto-expand ADC hub scope.

---

## Phase overview

Status icons follow `docs/10_dev/status.md` (✅ implemented or complete, 🟡 partial, 🔄 in progress, 🗓️ planned). Progress counts the rows of each phase's tables: 1 per done row, ½ per partial row; Kad6 is left out. It is an indicator of this list, not of interoperability. Dated milestones M0–M5 are in `docs/DEVELOPMENT_PLAN.md`.

| Phase | Status | Progress | Next milestone |
| --- | --- | --- | --- |
| 0 · Build & infrastructure | ✅ complete | `██████████` 100 % | — |
| 1 · Performance & stability | ✅ complete | `██████████` 100 % | — |
| 2 · ED2K protocol | 🟡 partial | `██▌░░░░░░░` 25 % | M2 |
| 3 · Kademlia | 🟡 partial | `████░░░░░░` 40 % | M2 |
| 4 · BitTorrent | 🗓️ planned | `░░░░░░░░░░` 4 % | M2 (MSE, BEP 6), M3 (uTP) |
| 5 · IPv6 and connectivity | 🗓️ planned | `░░░░░░░░░░` 0 % | M3 |
| 6 · Testing & quality | 🔄 in progress | `███▌░░░░░░` 36 % | M1 |
| 7 · Core/UI, headless | 🗓️ planned | `░░░░░░░░░░` 0 % | M4 |
| 8 · Multi-network differentiators | 🗓️ planned | `░░░░░░░░░░` 0 % | M5 |

---

## Current State Summary

- **Build System:** Visual Studio solution builds (MSVC toolset `v145`), CMake partial (HashLib + selected tests). Full-app CMake low priority; portable-slice CMake is the multiplatform foundation (`PORTABILITY_PLAN.md`, D-015).
- **Platforms:** Windows x64 **supported** (primary); Win32 **legacy, scheduled for retirement** (still CI/release in Stage A; 64-bit-only policy, D-024); Linux/macOS **planned** (not supported).
- **UI Framework:** MFC/Unicode complete on Windows; MFC is frontend, not future EnvyCore. Progressive desktop modernization is **planned** (#295; `docs/20_arch/UI_MODERNIZATION.md`) — adaptive Network lists first; no Qt/WinUI rewrite.
- **G2 / G1 / NMDC:** implemented and in scope to preserve. NMDC hub chat wires user-list merge (`$NickList` + `$MyINFO`) to remote `files.xml.bz2` browse via `CHostBrowser`; FileListing directories fill the Browse Host tree before `CNetwork` owns the hit chain; live hub interop unverified. **ADC/ADCS hub protocol is not implemented** (NMDC-side `ADCGet`/`ADCSND` ≠ ADC hubs). Feature depth vs latest ADC-EXT / gtk-gnutella unverified — do not auto-expand ADC.
- **BitTorrent v1:** DHT, ut_metadata, ut_pex, lt_tex, web seeds and trackers present; MSE/PE present but with known handshake defects (fixes in PRs #653, #656); no uTP, BEP 6 or BEP 55; live interop unverified (#507)
- **BitTorrent v2:** Library-only (Merkle tree + SHA-256); no wire protocol
- **ED2K:** Core transfers + SourceEx2 (0x83/0x84) wire format aligned to eMule/aMule locally; Hello honesty for AICH/SecureIdent/CryptLayer/Ext Multipacket. Compressed upload send path is **implemented** (#252) but live-unverified; AICH C2C, Ext Multipacket handlers, Buddy/`REASKCALLBACKTCP`, and live eMule/aMule interop still open (#160). **SecureIdent RSA is not implemented** (#75; do not advertise).
- **Kademlia (active: `Kademlia.cpp` only):** Bootstrap, ping, find_node, HELLO, and SEARCH **wire handlers** present; standard PUBLISH opcodes are recognized but **dropped unparsed** until #428; **source SEARCH_RES → `AddSourceED2K`** for HighID types 1/4 with outstanding-search context (keyword hits never create sources). **TCP firewall-detection baseline** (`FIREWALLED_REQ`/`RES` + ACK count) present; UDP firewall tester implemented locally (#515) but **not live-verified**; Buddy / UDP keys absent; outbound store-answer framing still simplified; live Kad2 interop **unverified**. Legacy `KadProtocol.cpp` / `KBucket` / `KadStorage` require undefined `ENVY_LEGACY_KADEMLIA` and are **inactive**.
- **IPv6:** Utilities exist, core connections IPv4-only (`docs/ipv6/PLAN.md`); prefer portable address types in #89
- **Headless / RPC:** not implemented (MFC GUI + limited Remote web UI); #161
- **Testing:** HashLib unit tests plus parser/policy/Hello smokes; opt-in live interop harness (`tools/interop/`, #160) is not required CI; protocol unit/integration seam remains #91

---

## ✅ Phase 0: Build & Infrastructure (COMPLETE)

- Visual Studio 2026 (v145) migration
- GitHub Actions CI/CD pipeline (Debug + Release, Win32 + x64)
- Google Test / custom test framework integration
- Code formatting (.clang-format), static analysis
- CMake for HashLib + tests
- OpenCppCoverage in CI

---

## ✅ Phase 1: Performance & Stability (COMPLETE)

- UI thread blocking fixes (file I/O moved to background)
- UI update batching (250ms timer, 50ms data caching)
- List processing O(n^2) elimination
- Memory management improvements (buffer reuse, smart pointers)
- Fixes to the legacy Envy RSA+RC4 packet handshake (decryption ordering, state machine). This handshake is **not** eMule CryptLayer and is now disabled; see `docs/10_dev/status.md`

---

## 🟡 Phase 2: ED2K Protocol Fixes (PARTIALLY COMPLETE)

**Goal:** Fix incorrect advertisements and finish partially implemented features.

### Done
- Large file support (64-bit request/send/compressed)
- HASHSETREQUEST2 / HASHSETANSWER2
- FileIdentifier support
- AICH hash tree building and verification (C2C recovery protocol still TODO)
- Concatenated UDP packet parsing fix
- SourceEx2 — REQUESTSOURCES2 (0x83) / ANSWERSOURCES2 (0x84) wire format in `EDClient.cpp` aligned to eMule/aMule; advertised via nOpt2 bit 10; IPv4-only tuples; live interop unverified (#160) (`SOURCE_EXCHANGE_INTEROP_NOTES.md`)
- SecureIdent **safe disable** (#75): `ED2K_VERSION_SECUREID = 0`; peers never marked verified; inbound SecureIdent packets ignored

### Not implemented (do not list as done)
- **eMule TCP protocol obfuscation (CryptLayer)** — not implemented (#540). The legacy Envy RSA+RC4 packet handshake over `ED2K_C2C_PUBLICKEY` (0x85) / Envy-only 0xB3 is a different, non-interoperable mechanism and stays disabled.
- **ED2K / Kad UDP obfuscation** — not implemented (#431); inbound Kad2 deobfuscation is in PR #583.
- **eMule RSA SecureIdent** — not implemented. Historical MD5/non-zero “verification” was invalid and is disabled. Do not advertise SecureIdent until a dedicated RSA workstream lands.

### TODO: Bugs / verification

| Item | Detail | Priority |
|------|--------|----------|
| **AICH hash algorithm** | Envy uses SHA-1 for AICH blocks; eMule uses MD4 — verify actual wire compatibility | Medium |

### TODO: Missing features

| Item | Detail | Priority |
|------|--------|----------|
| **Compressed upload** | Send-side `COMPRESSEDPART` / `COMPRESSEDPART_I64` implemented (`UploadTransferED2K::DispatchNextChunk`, `Ed2kCompressedUpload.h`); live eMule/aMule evidence still via #160 | Done (code) / unverified live |
| **Live ED2K interop** | Envy ↔ eMule Community / aMule (Hello, HighID/LowID, search, SourceEx, transfer) | P0 |
| **RSA SecureIdent** | Real eMule challenge-response after ED2K baseline (`docs/DEVELOPMENT_PLAN.md`); #539, draft PR #742 (packet handling without advertising) | P0/P1 |
| **TCP obfuscation (CryptLayer)** | eMule-compatible obfuscated TCP handshake, then Hello bits; #540 | P1 |
| **eMule credits (clients.met)** | Upload queue scoring; after SecureIdent; #589 | P2 |
| **AICH C2C protocol** | AICHFILEHASHREQ (0x9E) / AICHFILEHASHANS (0x9D) handlers — required for AICH corruption recovery from peers; #578, draft PR #737 | P1 |
| **MULTIPACKET_EXT2 full batching** | Current handler treats each entry as separate FILEREQUEST; implement proper batched processing | Low |
| **PUBLICIP_REQ / PUBLICIP_ANSWER** (0x97/0x98) | **Partial (phase 1):** inbound REQ answered with peer IPv4; outbound REQ when public IP unknown; ANSWER state-gated. Live interop via #160 | Low |
| **CALLBACK / REASKCALLBACKTCP** (0x99/0x9A) | **Partial (phase 1):** C2C CALLBACK (38-byte Buddy layout) when Kad ID matches; REASKCALLBACKTCP deferred (needs Buddy). Classic server push already existed | P0 baseline |
| **BUDDYPING / BUDDYPONG** (0x9F/0xA0) | Buddy system for low-ID clients; #516, PR #590 | P0 Kad/ED2K |
| **FWCHECKUDPREQ** (0xA7) | **Implemented locally (#515):** inbound 0xA7 answered with `KADEMLIA2_FIREWALLUDP` probes; outbound 0xA7 via dedicated `NODEFWCHECKUDP` lookup + dialed test clients; eMule tester state machine. Not live-verified (#160) | P0 Kad |

---

## 🟡 Phase 3: Kademlia DHT Completion (PARTIALLY COMPLETE)

**Goal:** Move from "wire-compatible for bootstrap" to "fully functional DHT participant."

### Done (wire surface in `Kademlia.cpp` — not app-complete)
- BOOTSTRAP_REQ/RES, PING/PONG, FIND_NODE, HELLO handlers
- Routing table — XOR zone tree (`Envy/KadRoutingTable.h`): `CanSplit` (K=10, KBASE=4, KK=5, max depth 127, 128-bit `zonePrefix`), LRU/type liveness, 1-slot replacement cache, stale-zone FIND_NODE refresh (arm +10s then 1h), `/24` diversity (2/bin, 10 global, 1 IP). HELLO_RES verify requires outstanding HELLO_REQ. Local tests only; live DHT evidence remains #160.
- nodes.dat import via `HostCache` (**implemented** for local files and validated HTTPS cold-start fallback: legacy v0 + new-format v1/v2/v3; v3 bootstrap edition bounded). Not a complete Kad bootstrap/interop claim.
- Rate limiting, blacklist integration
- Request tracking, IP endianness

### Partial (wire handlers exist; app integration incomplete)
- **SEARCH_KEY / SEARCH_SOURCE / SEARCH_RES** — handlers in `Kademlia.cpp`. **Source SEARCH_RES delivery:** inbound eMule/aMule framing parsed; outstanding search context; HighID sources → `AddSourceED2K` (`KadSearchResDelivery.h` + EnvyTests). Keyword SEARCH_RES does not create sources. Buddy/callback source types and live interop remain open. **App-trigger:** ED2K downloads call `SearchSource` when `EnableKad` is on (`DownloadWithSearch::MaybeSearchKadSources`); outbound SEARCH_SOURCE_REQ includes FileSize. `SearchKeyword` still has no app caller.
- **PUBLISH_KEY / PUBLISH_SOURCE / PUBLISH_NOTES / PUBLISH_RES** — opcode values match eMule/aMule (0x43/0x44/0x45/0x4B, ACK 0x4C); inbound packets are dropped unparsed and Envy never publishes. The previous non-standard publish handlers and unused senders were removed (#514); a standard implementation needs the TagList entry model (#428). Envy outbound answers to SEARCH_*_REQ still use simplified `WriteEntryTags` (not reference TagList, #427).
- Legacy `KadProtocol` / `KBucket` / `KadStorage` — **inactive** (`ENVY_LEGACY_KADEMLIA` undefined).

### TODO

| Item | Detail | Priority |
|------|--------|----------|
| ~~Deliver SEARCH_RES to downloads~~ | HighID source SEARCH_RES → `AddSourceED2K` (keyword excluded; buddy types deferred) | Done (partial) |
| ~~App-trigger source search~~ | Call `SearchSource` from ED2K download source acquisition when Kad is enabled (FileSize on REQ) | Done (partial) |
| **Align outbound SEARCH_RES/store tags** | Envy `WriteEntryTags` vs eMule AnswerID+TagList when answering peers | P1 |
| ~~Bucket splitting / LRU / refresh / eclipse `/24`~~ | Zone tree + LRU + bounded replacement + stale-zone FIND_NODE + `/24` caps (`KadRoutingTable.h`, EnvyTests) | Done (local; live #160) |
| ~~FIREWALLED_REQ/RES~~ | TCP firewall-detection baseline (exact 2/4-byte framing, bounded checks, public-IP consensus). UDP tester implemented separately (#515, see FWCHECKUDPREQ row) | Done (partial) |
| **FINDBUDDY_REQ/RES** | Buddy system for NAT traversal; #516, PR #590 | P0 |
| **CALLBACK_REQ/RES** | Kad callback mechanism; #516, PR #590 | P0 |
| **Kad UDP obfuscation + UDP verify keys** | Inbound deobfuscation (PR #583), then outbound obfuscation and `KadUDPKey` handling (stub today, `KadUDPKeys.h`); #431 | P1 |
| **Publish shared files (PUBLISH_KEY / PUBLISH_SOURCE)** | Needs the TagList entry model (#428) and republish timers; #585 | P1 |
| **Keyword search results to the UI** | `SearchKeyword` has no app caller; draft PR #738 | P1 |
| **Single-owner Kad engine (design)** | See Phase 7 *Kad threading model* | P2 |
| **UDP hole punching** | NAT traversal for firewalled nodes (historical Kad2; not Ember/eSE overlays) | P0 |
| ~~Firewall self-check~~ | TCP Unknown/Testing/Open/Firewalled via ACK consensus; UDP state via the #515 tester (Unknown/Testing/Open/Firewalled, not live-verified) | Done (partial) |
| **Wire EnableKadHello / KadFindValue** | Settings exist but are not read by `Kademlia.cpp` | Medium |
| ~~**Kad remote nodes.dat download**~~ | Validated HTTPS discovery type + bounded request/response + atomic replace with `.lkg`. Local ImportNodes v1/v2/v3 is done. Coordinate with #86/#160. Do not advertise Kad complete. | Done (cold-start slice; live interop remains P1) |
| **Kad6** | Experimental IPv6 overlay (eMule eSE). Distinct from Kad2. | P3 |

---

## 🗓️ Phase 4: BitTorrent Upgrades (TODO)

**Goal:** Close the gap with modern BT clients (libtorrent, qBittorrent, Transmission).

### 4.1 Transport & Security (no v2 dependency)

| Item | Detail | Priority |
|------|--------|----------|
| **Protocol encryption (MSE/PE)** | Present in `BTCrypto.h/cpp` and `CBTClient`, on by default, but the handshake has known defects (DH reduction, `crypto_provide` byte order, responder double read, PadB resync). Fixes: PRs #653 then #656. Live check vs libtorrent/qBittorrent via #507 | P1 |
| **uTP (BEP-29)** | UDP-based congestion-controlled transport; required by many modern peers; #537 | High |
| **HTTPS tracker support** | Accept `https://` tracker URLs | Medium |
| **HTTP scrape** | Uncomment and fix `ScrapeTracker()` in `BTInfo.cpp` | Medium |
| **Fast peers (BEP-6)** | Have/Allowed-Fast/Suggest-Piece/Reject — flag defined but never set; cap allowed-fast sets; #577 | Medium |
| **Local peer discovery (BEP-14)** | Receive-only today; send announces; #587 | Low |

### 4.2 BitTorrent v2 / BEP-52

| Item | Detail | Priority |
|------|--------|----------|
| **32-byte SHA-256 infohash** | Uncomment `m_oBTHv2`, implement `IsBitTorrentV2()` properly; #538 | High |
| **v2 .torrent parsing** | Parse `file tree`, per-file Merkle roots, `meta version` | High |
| **Hash request/response** (BEP-52 msg 21-23) | Wire protocol for Merkle piece verification | High |
| **Hybrid mode** (v1+v2 in one torrent) | Dual infohash, shared piece data | Medium |
| **v2 magnet download path** | Connect `btmh:` parsing to actual v2 metadata fetch | Medium |

### 4.3 Peer Exchange & Connectivity

| Item | Detail | Priority |
|------|--------|----------|
| **IPv6 peers in PEX** | Currently 6-byte compact (IPv4 only) | Medium |
| **Holepunch (BEP 55)** | `ut_holepunch` extension over LTEP; #576 | Medium |

---

## 🗓️ Phase 5: IPv6 and Connectivity (TODO) — P1

**Goal:** Dual-stack networking before any Kad6 work. References: eMule AI, eMule Qt, eMule eSE, `docs/ipv6/PLAN.md`.

| Item | Detail | Priority |
|------|--------|----------|
| **Core connection layer** | Change `CConnection` from `AF_INET` to dual-stack (`AF_INET6` with `IPV6_V6ONLY=0`); #89 | High |
| **NAT-PMP / PCP** | RFC 6886 / 6887 behind one NAT manager with UPnP; #536 | High |
| **Bind to interface / VPN leak guard** | Bind listen and outbound sockets to a chosen interface or address and stop traffic when it goes away (qBittorrent-style). No issue yet; needs the core connection layer first | Medium |
| **IP blocklists** | eMule `ipfilter.dat` / P2P lists with fast range lookup; #586 | Medium |
| **SOCKS5 proxy** | Evaluation; #543 | Low |
| **IPv6 in BT PEX** | 18-byte compact format for IPv6 peers | Medium |
| **IPv6 UPnP** | Port mapping for IPv6 | Medium |
| **UPnP GetExternalIP** | Currently returns empty; implement | Medium |
| **IPv6 in Kad DHT** | DHT already has IPv6 paths; integrate with core | Medium |
| **IPv6 in G2/G1** | Hub/ultrapeer connections over IPv6 | Low |

---

## 🔄 Phase 6: Testing & Quality (IN PROGRESS)

**Goal:** Expand test coverage beyond HashLib.

### Done
- HashLib unit tests plus about 90 EnvyTests source files under `tests/` and `tests/modules/` (parsers, policies, Hello golden vectors, Kad routing table)
- CI/CD test execution (Release + Debug, Win32 + x64)
- OpenCppCoverage code coverage in CI
- Code analysis, formatting checks, markdown link checking

### TODO

| Item | Detail | Priority |
|------|--------|----------|
| **Envy core static library** | Refactor core into a static lib to enable protocol unit tests | High |
| **ED2K packet parsing tests** | Test handshake, concatenated UDP, compressed parts | High |
| **BT protocol tests** | Test bencode, magnet parsing, DHT messages | Medium |
| **Parser fuzzing** | libFuzzer targets for wire parsers (Kad HELLO, source exchange first: PR #718), then bencode, G2, ED2K tags, DC lists; versioned regression corpus | P0/P2 |
| **Sanitizers** | ASan/UBSan on MFC-free test modules (PR #713) | P2 |
| **Integration tests** | Live Envy ↔ eMule Community / aMule (#160), BitTorrent clients (#507), DC++/AirDC++ (#508) | P0 |
| **Performance benchmarks** | Baseline metrics for download throughput, UI responsiveness, memory | Low |

---

## 🗓️ Phase 7: Core/UI, headless, Modern C++ (FUTURE / P1 architecture)

Incremental only. References: eMule Qt, aMule, aria2-next, Rucio. No rewrite. Portability plan: `docs/20_arch/PORTABILITY_PLAN.md`.

| Item | Detail | Priority |
|------|--------|----------|
| **EnvyCore extraction** | Protocol/transfer/library behind a stable internal API; keep MFC as first frontend (#161). New core APIs avoid MFC/Win32 types (D-013). | P1 |
| **First-party protocol test seam** | Parsers/state machines without MFC windows (#91); feeds EnvyCore. Portable CMake EnvyCore slice: draft PR #728 | P1 |
| **Kad threading model (design first)** | Today Kad state is reached from four threads: network (`CEDPacket::OnPacket` → `Kademlia.OnPacket`), UI timer (`WndMain.cpp` → `Kademlia.OnTimer`), transfers (`DownloadWithSearch.cpp` → `SearchSource`) and neighbours (`NeighboursWithConnect.cpp` → `Bootstrap`), serialized by `m_pKadSection` with a Transfers → Kad lock order (`KadLockOrder.h`). Recent fixes (#716, #741) are lock-scope bugs. Target: one owner thread with a command queue and copied results, no MFC types (rule 14). Deliver as an ADR in `docs/DECISIONS.md` plus one MFC-free test, before any code move | P2 |
| **Headless / CLI / RPC** | Native REST `/api/v1` (D-017); HTML Remote is not that API. Audit: `docs/20_arch/AUDIT_REMOTE_API_2026-09.md` | P1 |
| **\*arr download client** | qBittorrent Web API v2 **subset** after native transfers (D-018). Not “qBittorrent-compatible” until tests | P1/P2 |
| **Torznab client** | caps + search consumer for Prowlarr/Jackett; not a Torznab server | P2 |
| **Platform abstraction** | Sockets/DNS/FS/threads/RNG/NAT hooks behind portable interfaces; no mass `#ifdef` | P1 (after seam) |
| **CMake portable slice** | EnvyCore / parsers / HashLib / tests / headless with MSVC+Clang+GCC; no MFC required | P1 |
| **CMake for full MFC app** | Extend CMake to main app, services, plugins | Low |
| **Linux x86_64 CI bootstrap** | After portable tests exist; advisory until green | P1/P2 |
| **macOS ARM64 CI bootstrap** | After Linux path proves useful; advisory until green | P1/P2 |
| **Win32 Stage B/C** | Stop Win32 releases (#454), then remove Win32 build/CI and Crashpad (#455); phased per D-024 | P2 |
| **C++20 adoption** | Concepts, ranges, coroutines where beneficial | Low |
| **Protocol virtual dispatch** | Replace `switch(PROTOCOL_*) + downcast` with virtual methods on transfer/neighbour classes. Keep `/GR-`; do not enable global RTTI. The two C++ `dynamic_cast` ED2K defects (`EDPacket::WriteFile`, `CUploadQueue::StartImpl`) are already replaced with construction-proven `static_cast`. | Low |
| **Smart pointer migration** | Replace raw `new`/`delete` with `unique_ptr`/`shared_ptr` | Low |
| **Future multi-OS desktop GUI** | Qt/wx/etc. evaluation only after headless API; dedicated issue; not started | Deferred |

---

## 🗓️ Phase 8: Multi-network differentiators (PLANNED, after parity)

These are the features no single-protocol client can offer. They start only after the M1/M2 evidence in `docs/DEVELOPMENT_PLAN.md` exists. None is implemented as described today.

| Item | Detail | Priority |
|------|--------|----------|
| **Verified cross-network multi-source** | One download fed by ED2K, G2/G1, HTTP and BitTorrent sources, with a documented hash-binding rule: which hash proves which network's data, and when a hash learned on one network may be trusted on another (ED2K MD4 parts, AICH, SHA-1, TTH, BTIH v1, BEP 52 Merkle roots). Starts with an audit of today's behaviour (`status.md`, *Multi-network downloads*). Never merge on name or size alone | P3 |
| **Prefer alternate networks for LowID-only ED2K files** | #627 | P3 |
| **Unified search** | Protocol-aware query model and explicit modes (#434, #435) feeding one result list with per-network provenance | P4 |
| **Library metadata** | Hash and metadata index shared by all networks; incremental refresh (#385) | P4 |
| **Automation** | Watched folders (#352), then RSS feeds and subscriptions, categories and tags (qBittorrent, BiglyBT). RSS and tags have no issue yet | P4 |
| **Headless daemon + `/api/v1` + WebUI** | After EnvyCore (#161, #239, #542) | P4 |

---

## Priority Summary

Aligned with `docs/DEVELOPMENT_PLAN.md`. Near-term P0 ordering matches comparative gap analysis (Buddy / evidence before SecureIdent).

### P0 — ED2K / Kad interop baseline
1. Keep Hello honesty (do not advertise AICH / SecureIdent / CryptLayer / Ext Multipacket until wired and tested).
2. Buddy / `REASKCALLBACKTCP` / Kad callback source types (firewalled LowID reachability) before advertising Kad version or “firewall complete”.
3. Live evidence campaign `#160` (ED2K SX / `COMPRESSEDPART`, Kad Hello/obfuscation paths, BT MSE) with named SHA + artifacts — harness existence is not an interop claim.
4. Remaining firewalled / firewall-check behaviour still open under #86 (Buddy/callback; UDP tester code exists locally, not live-verified).
5. ~~Kad bucket splitting + LRU + refresh.~~ Routing maintenance landed (zone split / LRU / refresh / `/24` limits); live DHT evidence remains #160.
6. ~~SourceEx2 wire / Kad source SEARCH_RES HighID delivery (code present; live interop still unverified).~~
7. BT protocol encryption — MSE/PE is present but has known handshake defects; land PRs #653 then #656, then collect live evidence (#507).

### P0/P1 — SecureIdent RSA (after ED2K baseline)
8. Real eMule RSA SecureIdent **after** Buddy + baseline evidence. Not advertised today (`ED2K_VERSION_SECUREID = 0`).

### P1 — ED2K follow-ups (not BitTorrent)
9. AICH C2C protocol (wire → test → advertise).
10. Compressed ED2K upload — **code done**; live evidence via #160.

### P1 — IPv6, core/UI, headless, portability foundations
11. IPv6 address/socket/DNS/host-cache foundation (`docs/ipv6/PLAN.md`, #89). Prefer portable address types. No Kad6 yet.
12. Incremental `EnvyCore` / MFC split (#91 → #161; eMule Qt, aMule, aria2-next).
13. Evaluate daemon / CLI / REST or JSON-RPC.
14. Cross-platform foundations doc + decisions (D-012…D-015); Linux/macOS remain `planned`.

### P1 — Bootstrap follow-ups
After the 2026-09-18 catalogue refresh (`docs/30_protocols/bootstrap-sources.md`):
- Importer caps for `server.met` / hublist / GWC (P0 potential).
- Kad remote `nodes.dat` discovery type is implemented for validated HTTPS cold-start fallback. Local `ImportNodes` v1/v2/v3 + empty-cache local file path is implemented. Coordinate with #86/#160. Do not advertise Kad complete.
- Last-known-good remote catalogue (async, never block startup).

### P1/P2 — BitTorrent (do not drop; BEP-first)
15. BT uTP (BEP 29) — not wired; `Services/LibUTP` is unused by Envy code.
16. BT v2 infohash + .torrent parsing + wire (BEP 52). Prefer dedicated lots after Preview 2 / ED2K P0 pressure eases.

### P2 / P3
17. DHT/security research (Ember/Rucio ideas, Envy-specific, not Kad2).
18. Kad6 / eSE-style overlay only after IPv6 + Kad2 interop.
19. HTTPS trackers, LPD, remaining low-priority opcodes.
20. Direct Connect: harden existing NMDC paths only; **ADC hub protocol remains out of automatic scope**.

### Transfer settings UX (after this foundation)

Do not mix with protocol P0 work. Sequence after the foundation PR:

1. Prove and fix `MaxPerHost` allow vs enforce off-by-one (`AllowMoreTo` / `CanUploadFileTo`).
2. Simple-mode summary of the two global caps + existing download MaxFiles/MaxTransfers (no new preferences).
3. Queue overlap preview / criteria docs (keep Small/Large/Partial/eDonkey queues).
4. Label `BitTorrent.UploadCount` as BT-only if shown near upload queues.
5. Bind / IPv6 / VPN leak UI — blocked until the core exists.

See `docs/50_user/transfer-settings.md`.

---

## Development Principles

- **Evidence-based:** Priorities from Envy code plus specs; reference clients second
- **Fix bugs before features:** Mis-advertised capabilities can cause interop failures
- **Incremental delivery:** Each phase delivers working functionality; no full rewrite
- **Multi-network:** Keep BitTorrent, G1, G2, and Direct Connect while improving ED2K/Kad
- **Profile before optimizing:** Performance changes guided by profiling

---

## Reference implementations

Canonical registry, authority hierarchy, and “do not copy” notes:
`docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md` (D-008, D-023).

| Priority | Project | Role |
| ---: | --- | --- |
| P0 | [eMule Community](https://github.com/irwir/eMule) | ED2K/Kad2 wire reference |
| P0 | [aMule](https://github.com/amule-org/amule) | Interop + daemon architecture (`amule-project` legacy) |
| P1 | [eMuleBB](https://github.com/emulebb/emulebb) / [emulebb-rust](https://github.com/emulebb/emulebb-rust) / [padMule](https://github.com/ajbufort/padMule) | modern ED2K implementations / tests |
| P1 | [eMule Qt](https://github.com/ModderMule/emule-qt) | core/UI, IPC, REST |
| P1 | [eMule AI](https://github.com/eMuleAI/eMuleAI) | IPv6 / reachability (not ED2K-normative) |
| P1 | [aria2-next](https://github.com/AnInsomniacy/aria2-next), libtorrent, qBittorrent, Transmission | engine / BT (BEP first) |
| P2 | MorphXT (+ other historical mods via archive) | historical interop / feature research only |
| P2 | Shareaza / PeerProject / NeoLoader / MLDonkey | multi-network heritage |
| P2 | [Ember](https://github.com/untaimed18/Ember-P2P), [Rucio](https://github.com/ogarcia/rucio) | experimental / architecture; **not Kad2** |
| P3 | [eMule eSE](https://github.com/diad87/eMule-eSE-LiveTV) | IPv6/Kad6 R&D |

Optional local clones (gitignored): `Examples/References/<id>/` via
`tools/references/sync-references.ps1` (`-Group ed2k-immediate` for the next
ED2K/Kad workstream). Do not vendor or submodule these trees.
