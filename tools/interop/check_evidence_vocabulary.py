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

# Tokens that must appear in the README evidence-axis documentation.
REQUIRED_README_EVIDENCE_TOKENS = (
    "verified",
    "unverified",
    "pending_operator",
    "NOT_RUN",
    "not_applicable",
)


def main() -> int:
    values = tuple(state.value for state in EvidenceState)
    if values != CANONICAL_EVIDENCE_STATES:
        print(
            "CANONICAL_EVIDENCE_STATES drift:",
            values,
            "!=",
            CANONICAL_EVIDENCE_STATES,
            file=sys.stderr,
        )
        return 1
    if "NOT_RUN" not in values:
        print("EvidenceState must include NOT_RUN", file=sys.stderr)
        return 1
    if EvidenceState.NOT_RUN.value != "NOT_RUN":
        print("EvidenceState.NOT_RUN value must be the string NOT_RUN", file=sys.stderr)
        return 1

    # Enum membership is the allow-list for report validation.
    _ = {item.value for item in ProductionState}
    _ = {item.value for item in HarnessState}

    text = README.read_text(encoding="utf-8")
    for token in REQUIRED_README_EVIDENCE_TOKENS:
        # Backtick-wrapped token in the evidence vocabulary section.
        if not re.search(rf"`{re.escape(token)}`", text):
            print(f"tools/interop/README.md missing evidence token `{token}`", file=sys.stderr)
            return 1

    print(
        "evidence vocabulary OK:",
        ", ".join(CANONICAL_EVIDENCE_STATES),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
