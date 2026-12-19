# AGENTS.md — `Envy/` (MFC application)

Parent rules: root [`../AGENTS.md`](../AGENTS.md). Decisions: [`../docs/DECISIONS.md`](../docs/DECISIONS.md).

## Scope

Main Windows MFC/ATL UI, networking, library, and search code. Match the
**surrounding file** — this is a legacy MFC tree.

## Style

- Indentation: **tabs**, width 4. Braces: **Allman**.
- Hungarian-style members: `m_s` strings, `m_n` numbers, `m_b` bools, `m_p`
  pointers, `m_h` handles, `m_t` time/ticks, `m_o` objects/collections.
- Every `.cpp`: `#include "StdAfx.h"` first, then own header, project headers,
  SDK headers.
- Prefer `CString`, `CAtlList`, `CMap`, `CCriticalSection` / `CSingleLock` over
  `std::` equivalents inside MFC code unless at a clean portable boundary.
- **No** file-scope `using namespace std;`.
- Prefer `noexcept` over `throw()`; no `register`.
- Comments explain **why** (invariants, protocol, lifetime) — not process.

## Do not

- Reintroduce XP targeting or old `_WIN32_WINNT` floors.
- Bulk-reformat or re-encode legacy sources for drive-by cleanup.
- Expose new EnvyCore-bound APIs as raw MFC/Win32 types when a portable
  abstraction exists (root AGENTS / D-012…D-015).
