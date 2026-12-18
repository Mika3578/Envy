"""Regression: evidence / production / harness vocabulary stay aligned."""

from __future__ import annotations

import ast
import importlib.util
import sys
import unittest
from pathlib import Path

_INTEROP_ROOT = Path(__file__).resolve().parents[1]
if str(_INTEROP_ROOT) not in sys.path:
    sys.path.insert(0, str(_INTEROP_ROOT))

from envy_interop.constants import (  # noqa: E402
    CANONICAL_EVIDENCE_STATES,
    EvidenceState,
)
from envy_interop.report import ReportError, empty_payload, validate_report  # noqa: E402


class EvidenceVocabularyTests(unittest.TestCase):
    def test_not_run_present(self) -> None:
        self.assertEqual(EvidenceState.NOT_RUN.value, "NOT_RUN")
        self.assertIn("NOT_RUN", CANONICAL_EVIDENCE_STATES)

    def test_canonical_tuple_matches_enum(self) -> None:
        # Frozen allow-list must match enum exactly (detects both directions of drift).
        self.assertEqual(
            CANONICAL_EVIDENCE_STATES,
            tuple(state.value for state in EvidenceState),
        )
        self.assertIsInstance(CANONICAL_EVIDENCE_STATES, tuple)

    def test_canonical_is_literal_tuple_in_source(self) -> None:
        # Runtime id() checks cannot detect re-derivation; inspect the assignment AST.
        constants_path = _INTEROP_ROOT / "envy_interop" / "constants.py"
        tree = ast.parse(constants_path.read_text(encoding="utf-8"))
        assign: ast.AST | None = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "CANONICAL_EVIDENCE_STATES":
                        assign = node
                        break
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.target.id == "CANONICAL_EVIDENCE_STATES"
            ):
                assign = node
            if assign is not None:
                break
        self.assertIsNotNone(assign, "CANONICAL_EVIDENCE_STATES assignment missing")
        assert assign is not None  # narrow for type checkers
        value = assign.value
        self.assertIsInstance(value, ast.Tuple, "CANONICAL_EVIDENCE_STATES must be a tuple literal")
        assert isinstance(value, ast.Tuple)
        for elt in value.elts:
            self.assertIsInstance(elt, ast.Constant)
            assert isinstance(elt, ast.Constant)
            self.assertIsInstance(elt.value, str)
        names = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
        self.assertNotIn(
            "EvidenceState",
            names,
            "CANONICAL_EVIDENCE_STATES must not be derived from EvidenceState",
        )
        self.assertEqual(
            tuple(elt.value for elt in value.elts if isinstance(elt, ast.Constant)),
            CANONICAL_EVIDENCE_STATES,
        )

    def _payload(self) -> dict:
        return empty_payload(
            timestamp="2026-12-16T00:00:00Z",
            envy_revision="test",
            mode="dry-run",
            reference_client="none",
            reference_version="",
            artifact_dir="artifacts/test",
            network_class="none",
        )

    def test_validate_report_rejects_unknown_evidence_state(self) -> None:
        payload = self._payload()
        payload["scenarios"] = [
            {
                "id": "x",
                "result": "SKIP",
                "evidence_state": "fully_compatible",  # forbidden marketing word
            }
        ]
        with self.assertRaises(ReportError):
            validate_report(payload)

    def test_validate_report_accepts_not_run(self) -> None:
        payload = self._payload()
        payload["scenarios"] = [
            {
                "id": "x",
                "result": "SKIP",
                "evidence_state": "NOT_RUN",
                "production_state": "implemented",
                "harness_state": "evidence_hooks",
            }
        ]
        validate_report(payload)

    def test_check_evidence_vocabulary_script(self) -> None:
        script = _INTEROP_ROOT / "check_evidence_vocabulary.py"
        spec = importlib.util.spec_from_file_location("check_evidence_vocabulary", script)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.main(), 0)


if __name__ == "__main__":
    unittest.main()
