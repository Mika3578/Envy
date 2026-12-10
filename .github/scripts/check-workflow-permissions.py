#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fail when a workflow's top-level token permissions are missing or grant write.

Every job inherits the top-level ``permissions``; a write scope there reaches
jobs that never need it (OpenSSF Scorecard *Token-Permissions*). Each workflow
under ``.github/workflows/`` must declare top-level ``permissions`` that are
read-only (``{}``, ``read-all`` or scopes set to ``read`` / ``none``); a job
that needs a write scope declares it in its own ``permissions`` block.

    python3 .github/scripts/check-workflow-permissions.py [FILE...]

Self-test: python3 .github/scripts/check-workflow-permissions.selftest.py
"""

from __future__ import annotations

import sys
from pathlib import Path

READ_ONLY = {"read", "none"}
MAX_BYTES = 1 << 20


def strip_comment(value: str) -> str:
    """Drop a trailing YAML comment (`` #`` outside quotes) and surrounding quotes."""
    out = []
    quote = ""
    for i, ch in enumerate(value):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).strip().strip("'\"")


def top_level_permissions(text: str) -> tuple[str | None, list[tuple[str, str]]]:
    """Return (inline value, [(scope, value)]) of the top-level permissions key.

    The inline value is None when the key is absent. Only column-0 keys are
    top level; a block scalar's content is always indented, so it cannot
    start one.
    """
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if not line.startswith("permissions:"):
            continue
        inline = strip_comment(line[len("permissions:"):])
        scopes: list[tuple[str, str]] = []
        for body in lines[idx + 1:]:
            stripped = body.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not body[0] in " \t":
                break
            key, sep, value = stripped.partition(":")
            if sep:
                scopes.append((key.strip(), strip_comment(value)))
        return inline, scopes
    return None, []


def check(path: Path) -> list[str]:
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        return [f"{path}: larger than {MAX_BYTES} bytes"]
    inline, scopes = top_level_permissions(data.decode("utf-8", errors="replace"))
    if inline is None:
        return [f"{path}: no top-level permissions; add 'permissions: contents: read' "
                "(or {}) and grant writes per job"]
    if inline:
        if inline in ("{}", "read-all"):
            return []
        if inline.startswith("{") and inline.endswith("}"):
            scopes = []
            for item in inline[1:-1].split(","):
                key, sep, value = item.partition(":")
                if sep:
                    scopes.append((key.strip(), value.strip().strip("'\"")))
        else:
            return [f"{path}: top-level permissions '{inline}' is not read-only; "
                    "use 'contents: read' and grant writes per job"]
    errors = []
    for scope, value in scopes:
        if value not in READ_ONLY:
            errors.append(f"{path}: top-level '{scope}: {value}' grants every job a write "
                          "token; move it to the job that needs it")
    return errors


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(a) for a in argv]
    else:
        root = Path(__file__).resolve().parents[2]
        wf = root / ".github" / "workflows"
        files = sorted([*wf.glob("*.yml"), *wf.glob("*.yaml")])
    errors = [e for f in files for e in check(f)]
    for err in errors:
        print(f"::error::{err}")
    if errors:
        return 1
    print(f"Workflow permissions OK ({len(files)} workflows, top level read-only).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
