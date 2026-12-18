#!/usr/bin/env python3
"""Cheap vocabulary gate for interop evidence / production / harness axes.

Used by scripts/ci-fast.ps1 (and therefore ci-verify.ps1). Does not run live
peers, does not weaken required CI, and does not touch protocol production code.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_INTEROP_ROOT = Path(__file__).resolve().parent
if str(_INTEROP_ROOT) not in sys.path:
    sys.path.insert(0, str(_INTEROP_ROOT))

from envy_interop.constants import (  # noqa: E402
    CANONICAL_EVIDENCE_STATES,
    EvidenceState,
    HarnessState,
    ProductionState,
)

README = _INTEROP_ROOT / "README.md"

# Marker section in tools/interop/README.md that must document every token.
_EVIDENCE_SECTION_START = "## Three orthogonal states"
_EVIDENCE_SECTION_END = "### Final run results"


def _readme_evidence_section(text: str) -> str:
    start = text.find(_EVIDENCE_SECTION_START)
    if start < 0:
        raise ValueError(f"README missing section {_EVIDENCE_SECTION_START!r}")
    end = text.find(_EVIDENCE_SECTION_END, start)
    if end < 0:
        raise ValueError(f"README missing section {_EVIDENCE_SECTION_END!r}")
    return text[start:end]


def main() -> int:
    enum_values = tuple(state.value for state in EvidenceState)
    if enum_values != CANONICAL_EVIDENCE_STATES:
        print(
            "EvidenceState drift vs frozen CANONICAL_EVIDENCE_STATES:",
            enum_values,
            "!=",
            CANONICAL_EVIDENCE_STATES,
            file=sys.stderr,
        )
        return 1
    if set(enum_values) != set(CANONICAL_EVIDENCE_STATES):
        print("EvidenceState set mismatch vs CANONICAL_EVIDENCE_STATES", file=sys.stderr)
        return 1

    # Enum membership remains the allow-list for report validation.
    _ = {item.value for item in ProductionState}
    _ = {item.value for item in HarnessState}

    try:
        section = _readme_evidence_section(README.read_text(encoding="utf-8"))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    for token in CANONICAL_EVIDENCE_STATES:
        # Require backtick-wrapped token inside the orthogonal-states section.
        if not re.search(rf"`{re.escape(token)}`", section):
            print(
                f"tools/interop/README.md evidence section missing token `{token}`",
                file=sys.stderr,
            )
            return 1

    print(
        "evidence vocabulary OK:",
        ", ".join(CANONICAL_EVIDENCE_STATES),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
