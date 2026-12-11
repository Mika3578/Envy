#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Advisory aggregate of check results bound to one exact commit.

A required check contributes PASS only when its recorded SHA matches the
expected commit and its conclusion is success. Skipped, cancelled, missing,
pending, deferred, and results from another commit stay out of PASS.
This script is not a required check and does not call GitHub.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT_RUN"
NOT_APPLICABLE = "NOT_APPLICABLE"
INFRASTRUCTURE_ERROR = "INFRASTRUCTURE_ERROR"

EXIT = {
    PASS: 0,
    FAIL: 1,
    NOT_RUN: 2,
    INFRASTRUCTURE_ERROR: 3,
    NOT_APPLICABLE: 0,
}


def _sha(value: Any) -> str:
    return str(value or "").strip().lower()


def classify_check(expected_sha: str, record: dict[str, Any] | None) -> tuple[str, str]:
    """Return (status, reason) for one required check."""
    if record is None:
        return NOT_RUN, "missing"
    recorded = _sha(record.get("sha"))
    if not recorded:
        return INFRASTRUCTURE_ERROR, "result has no commit SHA"
    if recorded != _sha(expected_sha):
        return NOT_RUN, "result belongs to another commit"
    if record.get("stale") is True:
        return NOT_RUN, "stale result"
    if record.get("infrastructure_error") is True:
        return INFRASTRUCTURE_ERROR, "infrastructure error"
    conclusion = str(record.get("conclusion") or "").strip().lower()
    status = str(record.get("status") or "").strip().lower()
    if conclusion in {"timed_out", "startup_failure"}:
        return INFRASTRUCTURE_ERROR, conclusion
    if record.get("deferred") is True:
        return NOT_RUN, "deferred"
    if status and status != "completed":
        return NOT_RUN, status or "incomplete"
    if record.get("not_applicable") is True:
        reason = str(record.get("not_applicable_reason") or "").strip()
        if not reason:
            return NOT_RUN, "not_applicable without a reason"
        if conclusion in {"skipped", "neutral", "success"}:
            return NOT_APPLICABLE, reason
        return NOT_RUN, "not_applicable declaration does not match the conclusion"
    if conclusion in {"skipped", "neutral", "cancelled", ""}:
        return NOT_RUN, conclusion or "no conclusion"
    if conclusion == "success":
        return PASS, "success on the expected commit"
    if conclusion in {"failure", "action_required"}:
        return FAIL, conclusion
    return NOT_RUN, conclusion or "unrecognized conclusion"


def _latest_for(name: str, expected_sha: str, checks: list[dict[str, Any]]) -> dict[str, Any] | None:
    named = [c for c in checks if str(c.get("name") or "") == name]
    if not named:
        return None
    matching = [c for c in named if _sha(c.get("sha")) == _sha(expected_sha)]
    pool = matching or named
    def key(item: dict[str, Any]) -> str:
        return str(item.get("completed_at") or "")
    return sorted(pool, key=key)[-1]


def evaluate(snapshot: dict[str, Any]) -> dict[str, Any]:
    expected = _sha(snapshot.get("expected_sha"))
    required = list(snapshot.get("required") or [])
    checks = list(snapshot.get("checks") or [])
    if not expected or len(expected) != 40 or any(ch not in "0123456789abcdef" for ch in expected):
        return {
            "aggregate": INFRASTRUCTURE_ERROR,
            "expected_sha": expected,
            "checks": [],
            "reason": "expected SHA is missing or not a 40-character hex commit",
        }
    if not required:
        return {
            "aggregate": FAIL,
            "expected_sha": expected,
            "checks": [],
            "reason": "required check list is empty",
        }

    rows = []
    for name in required:
        record = _latest_for(str(name), expected, checks)
        status, reason = classify_check(expected, record)
        rows.append({"name": name, "status": status, "reason": reason})

    statuses = [row["status"] for row in rows]
    if INFRASTRUCTURE_ERROR in statuses:
        aggregate = INFRASTRUCTURE_ERROR
    elif FAIL in statuses:
        aggregate = FAIL
    elif NOT_RUN in statuses:
        aggregate = NOT_RUN
    elif all(status in {PASS, NOT_APPLICABLE} for status in statuses):
        aggregate = PASS
    else:
        aggregate = NOT_RUN
    return {"aggregate": aggregate, "expected_sha": expected, "checks": rows}


def load_snapshot(raw_path: str) -> dict[str, Any]:
    """Read one regular JSON file named by the caller.

    The path is resolved before opening. Symlinks, non-files, non-.json
    names, and files larger than MAX_SNAPSHOT_BYTES are rejected.
    """
    path = Path(raw_path).expanduser()
    if path.suffix.lower() != ".json":
        raise OSError("snapshot path must end with .json")
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise OSError("snapshot path must be a regular file")
    if info.st_size > MAX_SNAPSHOT_BYTES:
        raise OSError("snapshot file is larger than the accepted limit")
    resolved = path.resolve(strict=True)
    with open(resolved, encoding="utf-8") as handle:
        loaded = json.load(handle)
    if not isinstance(loaded, dict):
        raise json.JSONDecodeError("snapshot root must be an object", "", 0)
    return loaded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="JSON file with expected_sha, required, and checks")
    args = parser.parse_args(argv)
    try:
        snapshot = load_snapshot(args.snapshot)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"aggregate": INFRASTRUCTURE_ERROR, "reason": str(exc)}))
        return EXIT[INFRASTRUCTURE_ERROR]
    result = evaluate(snapshot)
    print(json.dumps(result, indent=2, sort_keys=True))
    return EXIT.get(result["aggregate"], 2)


if __name__ == "__main__":
    sys.exit(main())
