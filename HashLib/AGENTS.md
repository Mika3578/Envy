# AGENTS.md — `HashLib/`

Parent rules: root [`../AGENTS.md`](../AGENTS.md). Decisions: [`../docs/DECISIONS.md`](../docs/DECISIONS.md).

## Scope

First-party hashing (Tiger, ED2K, SHA1, MD4, …) and `HashTest`. Treat this tree
as **pure C++** intended for portable/reuse paths.

## Rules

- **Zero Win32 / MFC** in HashLib library sources: no `windows.h`, `CString`,
  HWND/HANDLE-oriented APIs, or MFC containers in the library interface.
- Prefer standard C++ (`std::` where the surrounding HashLib code already does)
  and keep headers free of Windows types.
- No file-scope `using namespace std;`. Prefer `noexcept` over `throw()`.
- Do not hand-edit vendored/upstream blobs under this tree; upgrade via the
  repository’s dependency process.
- Validate with `HashLib/HashTest` (Release|x64) after substantive hash changes.
