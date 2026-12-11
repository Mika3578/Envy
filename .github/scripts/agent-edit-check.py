#!/usr/bin/env python3
"""Post-edit check for agent file edits (Claude Code, Codex, Cursor).

Runs after an agent writes a file and reports, before CI would, an edit
inside a vendored tree, a lost or added UTF-8 BOM, changed line endings, and
new encoding corruption (U+FFFD, C1 controls, mojibake, damaged copyright
headers) in first-party sources. The baseline is the file as git would check
it out from HEAD, so local autocrlf settings do not cause false alarms.

Reads the hook payload (JSON) on stdin: Claude Code sends
{"tool_input": {"file_path": ...}}; Codex sends an apply_patch body in
{"tool_input": {"command": ...}}; Cursor (which also loads the Claude Code
hooks) sends a payload with "cursor_version". Findings go back to the agent:
exit 2 with stderr for Claude Code and Codex, an "additional_context" JSON
reply for Cursor. A clean edit exits 0.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_source_encoding_lib as enc  # noqa: E402

VENDORED_TREES = (
    "Services/zlib/",
    "Services/SQLite/",
    "Services/Bzlib/",
    "Services/UnRAR/",
    "Services/MiniUPnP/",
    "Services/GeoIP/",
    "Services/LibUTP/",
    "Plugins/RatDVDPlugin/",
    "Plugins/SWFPlugin/",
)


def git(root: Path, *args: str) -> bytes | None:
    try:
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def repo_root(path: Path) -> Path | None:
    start = path.parent if path.parent.is_dir() else Path.cwd()
    out = git(start, "rev-parse", "--show-toplevel")
    return Path(out.decode().strip()) if out else None


def baseline(root: Path, rel: str) -> bytes | None:
    """The HEAD blob as checkout would write it (eol and filters applied)."""
    blob = git(root, "cat-file", "--filters", f"HEAD:{rel}")
    return blob if blob is not None else git(root, "show", f"HEAD:{rel}")


def line_endings(data: bytes) -> tuple[int, int]:
    crlf = data.count(b"\r\n")
    return crlf, data.count(b"\n") - crlf


def findings(rel: str, base: bytes | None, head: bytes) -> list[str]:
    out: list[str] = []
    if rel.startswith(VENDORED_TREES):
        out.append("this file is in a vendored third-party tree; revert the edit (upgrade via vcpkg only)")
    if b"\0" in head[:8192]:
        return out
    if base is not None:
        if base.startswith(enc.UTF8_BOM) != head.startswith(enc.UTF8_BOM):
            out.append("the UTF-8 BOM was added or removed; keep the file's original BOM state")
        base_crlf, base_lf = line_endings(base)
        head_crlf, head_lf = line_endings(head)
        if base_lf == 0 and base_crlf and head_lf:
            out.append(f"the file uses CRLF line endings but {head_lf} LF-only line(s) were written")
        if base_crlf == 0 and base_lf and head_crlf:
            out.append(f"the file uses LF line endings but {head_crlf} CRLF line(s) were written")
    if enc.is_scanned_path(rel):
        base_metrics = enc.analyze_blob(base or b"")
        head_metrics = enc.analyze_blob(head)
        out += enc.compare_metrics(rel, base_metrics, head_metrics, base)
        out += enc.compare_whole_blob_regressions(base_metrics, head_metrics)
    return out


PATCH_FILE_RE = re.compile(r"^\*\*\* (Add File|Update File|Move to): (.+)$", re.M)


def edited_paths(payload: dict) -> list[tuple[str, str | None]]:
    """(written path, path whose HEAD blob is the baseline when it differs)."""
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    direct = tool_input.get("file_path") or tool_input.get("path") or payload.get("file_path")
    if isinstance(direct, str) and direct:
        return [(direct, None)]
    command = tool_input.get("command")
    if not (isinstance(command, str) and "*** Begin Patch" in command):
        return []
    out: list[tuple[str, str | None]] = []
    for kind, raw in PATCH_FILE_RE.findall(command):
        if kind == "Move to" and out:
            # A moved file keeps the baseline of the path it was moved from.
            source = out.pop()[0]
            out.append((raw.strip(), source))
        else:
            out.append((raw.strip(), None))
    return out


def relative(raw: str, base_dir: str, root: Path) -> str | None:
    path = Path(raw) if os.path.isabs(raw) else Path(base_dir) / raw
    try:
        return Path(os.path.realpath(path)).relative_to(root.resolve()).as_posix()
    except ValueError:
        return None


def check_path(raw: str, base_dir: str, source: str | None = None) -> tuple[str, list[str]] | None:
    path = Path(raw) if os.path.isabs(raw) else Path(base_dir) / raw
    if not path.is_file():
        return None
    root = repo_root(path)
    if root is None:
        return None
    rel = relative(raw, base_dir, root)
    if rel is None:
        return None
    base_rel = relative(source, base_dir, root) if source else rel
    base = baseline(root, base_rel) if base_rel else None
    problems = findings(rel, base, path.read_bytes())
    return (rel, problems) if problems else None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    if not isinstance(payload, dict):
        return 0
    base_dir = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    lines: list[str] = []
    for raw, source in edited_paths(payload):
        result = check_path(raw, base_dir, source)
        if result:
            rel, problems = result
            lines.append(f"Envy edit check on {rel} (AGENTS.md, encoding and vendored-tree rules):")
            lines += [f"- {problem}" for problem in problems]
    if not lines:
        return 0
    lines.append("Fix the file before continuing; do not reformat or re-encode it.")
    message = "\n".join(lines)
    if "cursor_version" in payload:
        print(json.dumps({"additional_context": message}))
        return 0
    print(message, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
