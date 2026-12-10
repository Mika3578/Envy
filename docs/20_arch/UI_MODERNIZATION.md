# Envy desktop UI modernization architecture

Status: **PARTIAL** (Phase 0 landed via #296; Phase 1 adaptive Network lists recorded as #297; Uploads column slice in progress)

Last updated: 2026-12-10
Tracker: [#295](https://github.com/Mika3578/Envy/issues/295)  
Audit base: `develop` @ `ccb4d20` (rebased after #292 and #293; original audit against `d3095e9`)

This document is the single source of truth for progressive modernization of the
**Windows MFC** desktop UI. Labels used below:

| Label | Meaning |
| --- | --- |
| VERIFIED CURRENT IMPLEMENTATION | Confirmed in current `develop` source |
| OBSERVED DEFECT | Seen in runtime screenshots and/or code |
| HYPOTHESIS | Plausible cause; needs runtime confirmation |
| RECOMMENDATION | Proposed direction |
| IMPLEMENTED | Landed on `develop` |
| PARTIAL | Some work done; remainder open |
| PLANNED | On the staged PR sequence; not started |
| NOT SUPPORTED | Explicitly out of scope |

Do **not** claim “UI modernization complete” after one or two screens.

---

## 1. Non-goals

- **NOT SUPPORTED:** Replace MFC with Qt, WinUI, WPF, or any other toolkit
- **NOT SUPPORTED:** Protocol / wire-format changes as part of UI PRs
- **NOT SUPPORTED:** Big-bang rewrite of `WindowManager` / all workspaces
- **NOT SUPPORTED:** Silently breaking the skin XML contract
- **NOT SUPPORTED:** Inventing Transfer tags/categories UI without core model (#232 owns that)
- **NOT SUPPORTED:** Claiming Linux/macOS UI support (MFC Windows frontend only)

---

## 2. Preflight snapshot (2026-09-20)

### Develop

- SHA: `ccb4d20` (includes #292 and #293; same audit base as the document header)
- Phase 0 docs originally audited `d3095e9`; rebased onto post-#292/#293 `develop`. Later merge of #294 was for branch currency only and does not change the UI audit conclusions.

### Open development PRs (historical preflight; hard cap was 3)

| PR | Title | Branch | Status |
| --- | --- | --- | --- |
| #292 | refactor(hashstring): drop register storage class (#84) | `refactor/hashstring-drop-register` | **MERGED** 2026-09-20 |
| #293 | chore(workflow): consolidate agent rules and strict review policy | `chore/consolidate-agent-workflow` | **MERGED** 2026-09-20 (replaced hard max-3 with soft target of 5) |
| #294 | test(interop): prepare current ED2K/Kad live evidence runs (#160) | `test/ed2k-kad-live-interop-evidence` | **MERGED** 2026-09-20 |

Phase 0 PR opened after #292 freed capacity under the then-current hard max-3. Current policy: soft open-PR target of 5 (`AGENTS.md` / #293).

### Existing UI / DPI work already merged (reuse)

| PR | Title | Precedent to reuse |
| --- | --- | --- |
| #134 | CoolMenu selection double-band under scaled items | `SCALE()` on owner-draw geometry; stretch one skin state |
| #135 | Clamp Search panel width to `SCALE(200)` | Per-window floor without raising global `SidebarWidth` |
| #137 | Search panel layout font/DPI aware | Font metrics + progressive Y layout |
| #138 | Skin engine P0 metrics hardening | Strict metric parse/clamp; HiDPI logical units deferred |
| #176 | System/Network log top-align (`CTextCtrl`) | Viewport helpers + EnvyTests |

### Related branches / docs

- No existing `docs/ui-modernization-plan` or `fix/ui-adaptive-network-lists` branch
- No prior dedicated UI-modernization architecture doc under `docs/20_arch/`
- Skin metrics remain pixel-oriented settings (`ToolbarHeight` 28, `GroupsbarHeight` 24, `HeaderbarHeight` 64, `SidebarWidth` default `SCALE(200)`, `RowSize` default `SCALE(17)`, `Splitter` 6)

---

## 3. Design target (references only)

Use a restrained combination of:

- **Windows / Fluent** principles for hierarchy, spacing, navigation, command placement
- **qBittorrent** density for transfer/peer tables and filters
- **Transmission** for simplicity where advanced chrome is unnecessary
- **BiglyBT / AirDC++** for power-user organization patterns
- **Historical Envy / Shareaza** only where needed for multi-network semantics

Do not copy competing clients’ code. Do not add WinUI merely to imitate Fluent.

---

## 4. Screen-by-screen architecture map

### 4.1 Shell / navigation — OBSERVED DEFECT + VERIFIED

| Layer | Primary files | Notes |
| --- | --- | --- |
| Menu bar | `WndMain.*` | Standard MFC menus |
| Document / profile tab strip | `CtrlMainTabBar.*` | e.g. `groland [33/33]` |
| Main workspace toolbar | `CtrlCoolBar.*`, `CoolInterface.*` | Large icon+text: Home, Transfers, Network, … |
| Panel chrome | `WndPanel.*` | Yellow header; plain-text “Close” when unskinned |
| Window manager | `WindowManager.*` | Child workspace lifecycle |

**OBSERVED:** Four vertical navigation layers before content. Search appears in multiple places. Protocol selectors and actions share bottom bars on Network panes.

**PLANNED target navigation** (Phase 2+; map functions, do not delete):

```
Home
Search
Transfers
Library
Network
  Connections   → Neighbors (current peers/hubs/servers)
  Discovery     → Host Cache (G1/G2/ED2K/Kad/DC/BT as supported)
  Diagnostics   → System log, traffic, packet/search monitors
Media
Chat
Settings
```

Do not confuse **protocol** with **discovery mechanism**.

### 4.2 Network — Neighbors — VERIFIED + OBSERVED DEFECT

- Files: `WndNeighbours.*`, `LiveList.*`, `LiveListSizer.*`
- Default columns (current `develop`): Address 110, Port 42, Time 56, Traffic 84, Total 96, Packets 70, Flow 0, Leaves 52, Mode 84, Client 110, Name 100, Country 54
- `OnSize` → `m_pSizer.Resize(cx)` (proportional `CLiveListSizer`, gated by `Settings.General.SizeLists` default **false**) then `SizeListAndBar` (list + toolbar chrome). Neither path is a column-class-aware fill; Phase 1 adds an explicit adaptive allocator alongside these.
- Persistence: `Settings.LoadList` / `SaveList` (`CNeighboursWnd`) for widths/order/sort
- `CLiveListSizer` attached **without** `bScale`; gated by `Settings.General.SizeLists` default **false**

### 4.3 Network — Host Cache — VERIFIED + OBSERVED DEFECT

- Files: `WndHostCache.*`
- Default columns: Address 140, Port 60, Last Seen 128, Failures 60, CurUsers 60, MaxUsers 60, Name 140, Description 140, Client 100, Country 60 (+ debug cols width 0)
- Same `SizeListAndBar` / non-adaptive behavior
- Protocol view modes (selectors must expose only real support): **G2, G1, ED2K, Kad, DC, BT**, plus **G2 Horizon** (`PROTOCOL_NULL` — maps to the G2 cache filtered through `HubHorizonPool`; **not** an aggregate/all-protocol mode; UI handler `OnHostcacheG2Horizon`)
- Persistence: `CHostCacheWnd` list state

### 4.4 Network — System / Discovery — PARTIAL interest

- `WndSystem.*` — log (`CTextCtrl`); top-align fixed in #176
- `WndDiscovery.*` — discovery services list; same list/bar pattern

### 4.5 Transfers — PLANNED (Phase 3)

- Files: `WndDownloads.*`, `WndUploads.*`, `CtrlDownloads.*`, `CtrlUploads.*`, `CtrlDownloadTabBar.*`
- Uses `GroupsbarHeight` + `ToolbarHeight`; fragmented top/bottom command areas
- Target: compact command bar, optional categories sidebar **only when #232 core exists**, main table, optional details; no fake protocol-only tabs

### 4.6 Home — PLANNED (Phase 4)

- Files: `WndHome.*`, `CtrlHome*.*`
- Fixed `SidebarWidth` split; large branding banner (`HeaderbarHeight`)
- Target compact dashboard: connection summary, speeds, quick search, add link/torrent, recent activity/library, actionable warnings — **no fake core data**

### 4.7 Library — PLANNED (Phase 5)

- Files: `WndLibrary.*`, `CtrlLibraryFrame.*`, `CtrlLibrary*View.*`, `CtrlLibrary*Panel.*`
- Visually fragmented bars; preserve storage/indexing semantics

### 4.8 Settings — PLANNED (Phase 6)

- Existing settings pages; navigation/layout only in that phase

### 4.9 Media — PLANNED (Phase 7)

- Files: `WndMedia.*`, `CtrlMediaFrame.*`, `CtrlMediaList.*`
- Historical fixed geometry, tiny controls, dark surface vs yellow chrome

### 4.10 Chat / IRC — PLANNED (Phase 8)

- Files: `WndIRC.*`, `CtrlIRCFrame.*`, `WndChat.*`, `CtrlPrivateChatFrame.*`
- Task-pane style; manual layout; `EDIT_HEIGHT` / toolbar stacks

### 4.11 Scalable assets — PLANNED (Phase 9)

- Audit licenses, skin compatibility, resource loading **before** bulk icon work
- Prefer multi-resolution assets compatible with current MFC/skin pipeline

---

## 5. Fixed geometry / DPI inventory (selected)

| Token / pattern | Location / default | Status |
| --- | --- | --- |
| `SCALE(size)` | `StdAfx.h` — uses `Settings.Interface.DisplayScaling` (100–200) | VERIFIED; threshold under 110 skips scale |
| `DisplayScaling` | Settings range 100–200; Init replaces values outside 101–200 with a system-DPI-derived value that can still be 100 | VERIFIED |
| `InsertColumn` fixed px | `WndHostCache`, `WndNeighbours`, many lists | OBSERVED DEFECT for Network lists |
| `ToolbarHeight` | Skin setting default 28 | VERIFIED |
| `GroupsbarHeight` | default 24 | VERIFIED |
| `HeaderbarHeight` | default 64 | VERIFIED |
| `SidebarWidth` | default `SCALE(200)` | VERIFIED; Search floor in #135 |
| `Splitter` | default 6 | VERIFIED |
| `RowSize` | default `SCALE(17)`, clamp 16–40 | VERIFIED |
| 16px icon assumptions | Image lists, flags imagelist height | VERIFIED; Phase 9 concern |
| `SizeListAndBar` | `WndChild.cpp` | VERIFIED — resizes chrome only |
| `CLiveListSizer` | Proportional; requires `SizeLists` | VERIFIED CURRENT; insufficient for fill columns |
| `LoadList`/`SaveList` | Registry `ListStates` hex widths/order | VERIFIED — preserve in Phase 1 |
| Panel Close text | `WndPanel.cpp` hard-coded `L"Close"` | OBSERVED DEFECT |
| Owner-draw hit rects | CoolBar, Panel, Media, IRC | Audit per phase |

---

## 6. Reusable UI foundation (RECOMMENDATION)

Before screen-by-screen cosmetics, introduce first-party helpers (names indicative):

| Concern | Approach |
| --- | --- |
| DPI/font spacing | Build on `SCALE()` + font metrics (#137 style); prefer logical tokens over raw literals |
| Min control / hit size | Pointer floor ≥ `SCALE(24)` (24 effective px at any scaling — **not** a Windows touch target). Touch-friendly targets aim for ~40 EP where touch input is in scope. |
| Toolbar / header / row metrics | Centralize reads of Skin.* with DPI-aware clamps; do not break skin XML readers |
| Adaptive list columns | Pure layout calculator (unit-testable) classifying columns: **fixed**, **bounded**, **flexible** |
| Fill columns | At least one flexible column absorbs unused width |
| User widths / order | Preserve `LoadList`/`SaveList` order/sort. Phase 1: **in-session** sticky via HDN capture; **cross-restart** sticky mask under `ListStates` `*.Sticky`; before `SaveList`, non-sticky columns are normalized to preferred widths so allocator fill is not persisted as user intent. Do not write registry on every `WM_SIZE`. |
| Empty states | Shared pattern later; not Phase 1 |
| Command bars / page headers | Shared spacing after shell phase |
| Semantic colors | Prefer `Colors.*` roles; light/dark later if feasible |
| Skin contract | If metrics semantics change: document old → new → fallback → migration |

### Adaptive column algorithm (Phase 1)

1. Measure client width (minus scrollbar)
2. Sum sticky user widths + fixed mins for remaining
3. Clamp bounded columns to [min, max]
4. Distribute remainder to flexible columns by weight
5. Guard: no negative widths, no overflow, no resize feedback loop, degrade on narrow windows
6. Anticipate long IPv6 textual addresses (#89) in Address column bounds

Prefer extracting pure functions under something like `Envy/AdaptiveListColumns.h` (or `tests/`-friendly header) with EnvyTests coverage.

**Persistence:** `SaveList`/`LoadList` still serialize displayed widths (`ListStates` Ordering/Widths/Sort). Phase 1 adds `ListStates` `*.Sticky` bitmask and normalizes non-sticky columns to preferred widths before `SaveList`, so allocator fill is not treated as user intent after restart.

**Relation to `CLiveListSizer`:** keep for compatibility when `SizeLists` is enabled; Phase 1 adaptive allocator is a **new**, column-class-aware path used explicitly by Neighbors / Host Cache (do not silently change global SizeLists semantics for all lists).

---

## 7. Resource-loading diagnosis

Runtime System log (Debug) reported failures. Classification:

| Message | Classification | Evidence |
| --- | --- | --- |
| `Failed to load Emoticons.` | **HYPOTHESIS:** packaging / `DataPath` / XML load failure — **not** missing repo assets | `Emoticons.Load()` reads `Settings.General.DataPath + L"Emoticons.xml"`; repo ships `Data/Emoticons.xml` + `Emoticons.png`. Logged from `Envy.cpp` on startup always (not Debug-only). |
| `Failed to load Flags.` | **HYPOTHESIS:** runtime `DataPath` / skin watermark / decode path — default `Flags.png` **passes** 26× grid checks (468×312) | `Flags.Load()` from `WndMain` skin change; returns FALSE on load/validate failure. |
| `Failed to load string 40100.` | **VERIFIED CURRENT:** Debug-only `Skin::LoadString` | `40100` = `ID_OPEN_DOWNLOADS_FOLDER`. Logged only under `#ifdef _DEBUG` when skin map + `CString::LoadString` both miss. Often menu/command ID without STRINGTABLE entry at call site. |
| `Failed to load string 40408.` | Same | `40408` = `ID_TOOLS_CREATETORRENT` |

**RECOMMENDATION:** Track as dedicated issue/PR when root cause is verified:

- Issue: `[ui][resources] Fix missing runtime UI resources and string mappings`
- Branch: `fix/ui-resource-loading`
- PR: `fix(ui): restore missing runtime resources and string mappings`

Do **not** hide these messages during UI layout PRs.

---

## 8. Skin compatibility risks

| Risk | Notes |
| --- | --- |
| Pixel metrics in skin XML | Skins encode toolbar/sidebar heights; changing interpretation needs fallback |
| Watermarks / bitmaps | List backgrounds, flags via `Skin.GetWatermark(L"CFlags")` |
| Icon strips | 16px assumptions; Phase 9 only after license audit |
| PeerProject / Shareaza skins | ~182 px sidebars still valid (#135 deliberately avoided global floor raise) |
| Language XML | Do not hardcode English when localized resource exists; panel “Close” currently hard-coded |

---

## 9. Accessibility (audit checklist)

Apply per phase; do not regress:

- Keyboard navigation and tab order
- Visible focus
- Screen-reader-friendly labels where MFC allows
- Minimum clickable areas (pointer floor ≥ `SCALE(24)`; touch ~40 EP where in scope)
- Text contrast / high-contrast
- Status not color-only
- DPI 100/125/150/175/200
- Long translations (e.g. French)
- RTL smoke if supported

---

## 10. Comparison (design references)

| Client | Useful for | Not copying |
| --- | --- | --- |
| qBittorrent | Dense transfer tables, filters, details tabs | Qt widgets / WebUI |
| Transmission | Sparse chrome, clear primary actions | GTK simplicity as a rewrite mandate |
| BiglyBT | Advanced organization | Java SWT UI |
| AirDC++ | Multi-hub power-user density | Exact DC++ layouts |
| Envy/Shareaza lineage | Multi-network Host Cache / Neighbors semantics | Frozen 2000s density without DPI |

---

## 11. Host Cache protocol selector truth table

| Selector | Backed by HostCache list | Notes |
| --- | --- | --- |
| G2 Horizon (`PROTOCOL_NULL`) | G2 cache + `HubHorizonPool` filter | VERIFIED — **not** aggregate/all-protocol |
| Gnutella2 | Yes | VERIFIED |
| Gnutella1 | Yes; UI gated by G1 enable/show | VERIFIED |
| eDonkey / ED2K | Yes; server.met import | VERIFIED |
| Kad | Yes; bootstrap via nodes.dat paths | Kad2 still partial/unverified overall |
| Direct Connect | Yes; hublist import | NMDC; ADC hubs NOT SUPPORTED |
| BitTorrent | Yes | DHT/bootstrap hosts; not “full BT UI” |

---

## 12. PR sequence (exact names)

| Order | Branch | PR title | Status |
| --- | --- | --- | --- |
| 0 | `docs/ui-modernization-plan` | `docs(ui): define desktop modernization architecture` | **IMPLEMENTED** (#296) |
| 1 | `fix/ui-adaptive-network-lists` | `fix(ui): make network lists adaptive and DPI-aware` | **PARTIAL** — Neighbors + Host Cache + helpers (#297); awaiting merge |
| 2 | `refactor/ui-shell-navigation` | `refactor(ui): simplify main shell and navigation hierarchy` | PLANNED after Phase 1 merge |
| 3 | `refactor/ui-transfers-layout` | `refactor(ui): modernize transfers workspace layout` | PLANNED |
| 4 | `refactor/ui-home-dashboard` | `refactor(ui): modernize home dashboard` | PLANNED |
| 5 | `refactor/ui-library-layout` | `refactor(ui): simplify library workspace layout` | PLANNED |
| 6 | `refactor/ui-settings-layout` | `refactor(ui): modernize settings layout and navigation` | PLANNED |
| 7 | `refactor/ui-media-layout` | `refactor(ui): modernize media player workspace` | PLANNED |
| 8 | `refactor/ui-chat-layout` | `refactor(ui): modernize chat and IRC workspace` | PLANNED |
| 9 | `refactor/ui-scalable-assets` | `refactor(ui): improve scalable icons and visual resources` | PLANNED after asset audit |
| * | `fix/ui-resource-loading` | `fix(ui): restore missing runtime resources and string mappings` | Optional parallel when cause verified |

---

## 13. Phase 1 scope bound

**In scope**

- Reusable adaptive column layout helpers (+ EnvyTests)
- `WndNeighbours` / `WndHostCache` adoption
- DPI-aware default column mins via `SCALE()` where appropriate
- Preserve user column widths/order via existing `LoadList`/`SaveList`
- Docs / CHANGELOG updates for the slice

**Out of scope**

- Shell / Home / Transfers / Library / Media / Chat rewrites
- Global `SizeLists` behavior change for all windows
- Icon pack replacement
- Protocol behavior
- Resource-loading fix unless trivial and caused by touched code

**Expected files (indicative)**

- New: adaptive column helper header (+ test)
- `Envy/WndNeighbours.cpp` / `.h` (minimal)
- `Envy/WndHostCache.cpp` / `.h` (minimal)
- Possibly `LiveListSizer` touch only if shared safely
- `CHANGELOG.md`, `docs/DEVELOPMENT_PLAN.md`, this doc status → PARTIAL/IMPLEMENTED for Phase 1 items

---

## 14. Test / validation matrix

### Automated

- Release x64 + Release Win32 Envy builds
- Debug x64 where practical
- EnvyTests for layout helpers: width 0 / tiny / min / normal / wide / ultrawide; hidden/reordered/user widths; multiple flex columns; scale factors 100–200; arithmetic boundaries

### Manual (Phase 1)

- Resolutions: 1280×720, 1920×1080, 2560×1440
- Scaling: 100%, 125%, 150%, 200%
- Continuous resize narrow ↔ wide
- Default skin + one alternate/legacy skin
- English + one longer translation (e.g. French)
- RTL smoke if available
- Neighbors + Host Cache every protocol mode
- Restart preserves list state
- No crash / ASSERT / negative width / resize loop / persistent flicker

---

## 15. Protect develop / CI

Follow live Protect develop ruleset and AGENTS.md:

- Squash-only, signed commits, ≥1 non-author APPROVED review
- Required checks green; no ruleset bypass
- Soft open development PR target of 5 (historical hard max-3 superseded by #293)
- After push: `gh pr checks <PR> --repo Mika3578/Envy --required --watch --fail-fast --interval 5`

---

## 16. Phase 1 window roadmap (independent lots)

This sequence extends the screen map. It does not open every lot at once. Later lots start only after the previous implementation slice has a reviewable result. Protocol behavior stays out of UI lots.

| Lot | Scope | Status |
| --- | --- | --- |
| 1 | Common foundation: column visibility, order, width, persistence, typed sort, captions, duration/size/rate formatting, DPI widths, unknown tokens, per-protocol profiles | PARTIAL — adaptive list allocator already used by Neighbours and Host Cache; Uploads uses `UploadColumnModel.h` because the window is owner-drawn |
| 2 | Uploads | PARTIAL — optional verified columns, legacy width migration, header menu, typed sort within each queue. Waiting time, lifetime totals, credits, requested parts, and SecureIdent verification remain unavailable |
| 3 | Host Cache and servers | PLANNED after Windows validation of lot 2 |
| 4 | Downloads | PLANNED |
| 5 | Neighbours | PLANNED |
| 6 | Search | PLANNED |
| 7 | Library | PLANNED |
| 8 | Kad view | PLANNED; depends on the parallel ED2K/Kad audit and must not change protocol behavior |
| 9 | Discovery | PLANNED; related open issue #420 |
| 10 | Statistics | PLANNED; graph issues #632 and #637 |
| 11 | Diagnostics | PLANNED; open PR #634 already repairs diagnostic windows |
| 12 | Settings | PLANNED |
| 13 | Home | PLANNED |
| 14 | Accessibility and translations | PLANNED; new Uploads captions are English until language files map them |

Uploads keeps the existing Active / Queued / History / Torrent filters. The default `Uploads.FilterMask` value `0xFFFFFFFD` leaves the queued bit off. Changing that default is a separate behavior decision.

Existing configuration keys `ListStates` `CUploadCtrl.Ordering` and `CUploadCtrl.Widths` are preserved. A saved 9-column layout is migrated by keeping those widths and leaving new columns hidden.

## 17. Runtime evidence index

Screenshots used for this audit (Debug run, 2026-09-20): Host Cache, Neighbors+System, Neighbors, Home, Transfers, Library, Media, Chat — supplied by maintainer; truncated Network columns and multi-layer chrome are OBSERVED DEFECTS reconciled with source above.
