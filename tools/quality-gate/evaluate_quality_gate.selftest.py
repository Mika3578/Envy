#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Self-tests for the advisory SHA-exact quality gate."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_quality_gate as gate  # noqa: E402

SHA = "825387fbfe39e5e34245b0f25fe1a521b4367709"
OTHER = "9bae5633f74234defbc5f25c835463e01da09309"


def check(name: str, conclusion: str = "success", sha: str = SHA, **extra):
    row = {
        "name": name,
        "sha": sha,
        "status": "completed",
        "conclusion": conclusion,
        "completed_at": extra.pop("completed_at", "2026-12-11T00:50:00Z"),
    }
    row.update(extra)
    return row


def snapshot(checks, required=None):
    return {
        "expected_sha": SHA,
        "required": required or ["Build x64 Release", "Lint build files"],
        "checks": checks,
    }


class QualityGateTests(unittest.TestCase):
    def test_all_success_on_exact_sha_passes(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.PASS)

    def test_missing_required_is_not_run(self):
        result = gate.evaluate(snapshot([check("Build x64 Release")]))
        self.assertEqual(result["aggregate"], gate.NOT_RUN)
        self.assertEqual(result["checks"][1]["status"], gate.NOT_RUN)
        self.assertEqual(result["checks"][1]["reason"], "missing")

    def test_skipped_required_is_not_pass(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "skipped"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)
        self.assertNotEqual(result["aggregate"], gate.PASS)

    def test_cancelled_required_is_not_run(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "cancelled"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.NOT_RUN)
        self.assertEqual(result["checks"][0]["reason"], "cancelled")

    def test_other_commit_success_does_not_count(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", sha=OTHER),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)
        self.assertIn("another commit", result["checks"][0]["reason"])
        self.assertNotEqual(result["aggregate"], gate.PASS)

    def test_stale_success_is_not_run(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", stale=True),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)
        self.assertEqual(result["aggregate"], gate.NOT_RUN)

    def test_deferred_success_is_not_run(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", deferred=True),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)
        self.assertNotEqual(result["aggregate"], gate.PASS)

    def test_failure_fails_the_aggregate(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "failure"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.FAIL)

    def test_timeout_is_infrastructure_error(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "timed_out"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.INFRASTRUCTURE_ERROR)

    def test_explicit_not_applicable_can_pass(self):
        result = gate.evaluate(snapshot([
            check(
                "Build x64 Release",
                "skipped",
                not_applicable=True,
                not_applicable_reason="workflow does not apply to this event",
            ),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_APPLICABLE)
        self.assertEqual(result["aggregate"], gate.PASS)

    def test_not_applicable_without_reason_is_not_run(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "skipped", not_applicable=True),
            check("Lint build files"),
        ]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)
        self.assertNotEqual(result["aggregate"], gate.PASS)

    def test_later_failure_on_same_sha_wins_over_earlier_success(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", completed_at="2026-12-11T00:40:00Z"),
            check("Build x64 Release", "failure", completed_at="2026-12-11T00:50:00Z"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.FAIL)

    def test_success_on_expected_sha_is_preferred_over_other_commit(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", sha=OTHER, completed_at="2026-12-11T01:00:00Z"),
            check("Build x64 Release", completed_at="2026-12-11T00:50:00Z"),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.PASS)

    def test_pending_is_not_run(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", status="in_progress", conclusion=""),
            check("Lint build files"),
        ]))
        self.assertEqual(result["aggregate"], gate.NOT_RUN)

    def test_empty_required_list_fails(self):
        result = gate.evaluate({"expected_sha": SHA, "required": [], "checks": []})
        self.assertEqual(result["aggregate"], gate.FAIL)

    def test_queued_rerun_with_no_timestamp_prevents_older_success(self):
        rows = [check("Build x64 Release"),
                check("Build x64 Release", "", status="queued", completed_at=None)]
        result = gate.evaluate(snapshot(rows + [check("Lint build files")]))
        self.assertEqual(result["checks"][0]["status"], gate.NOT_RUN)

    def test_newer_attempt_wins_even_if_the_older_attempt_finishes_last(self):
        rows = [check("Build x64 Release", started_at="2026-12-11T00:40:00Z",
                      completed_at="2026-12-11T01:00:00Z"),
                check("Build x64 Release", "failure", started_at="2026-12-11T00:50:00Z",
                      completed_at="2026-12-11T00:55:00Z")]
        result = gate.evaluate(snapshot(rows + [check("Lint build files")]))
        self.assertEqual(result["aggregate"], gate.FAIL)

    def test_conflicting_results_with_the_same_timestamp_are_infrastructure_error(self):
        rows = [check("Build x64 Release"), check("Build x64 Release", "failure")]
        for build_records in (rows, list(reversed(rows))):
            result = gate.evaluate(snapshot(build_records + [check("Lint build files")]))
            self.assertEqual(result["aggregate"], gate.INFRASTRUCTURE_ERROR)

    def test_missing_status_cannot_pass(self):
        result = gate.evaluate(snapshot([check("Build x64 Release", status=None), check("Lint build files")]))
        self.assertEqual(result["checks"][0]["status"], gate.INFRASTRUCTURE_ERROR)

    def test_malformed_snapshot_collections_are_infrastructure_error(self):
        for fields in ({"checks": [1]}, {"required": "Build x64 Release"}, {"required": [None]}):
            data = snapshot([])
            data.update(fields)
            with self.subTest(fields=fields):
                self.assertEqual(gate.evaluate(data)["aggregate"], gate.INFRASTRUCTURE_ERROR)

    def test_blocked_is_an_explicit_verdict(self):
        result = gate.evaluate(snapshot([check("Build x64 Release", "", status="queued", blocked=True),
                                         check("Lint build files")]))
        self.assertEqual(result["aggregate"], gate.BLOCKED)

    def test_all_not_applicable_is_not_a_pass(self):
        result = gate.evaluate(snapshot([
            check("Build x64 Release", "skipped", not_applicable=True, not_applicable_reason="not targeted"),
        ], ["Build x64 Release"]))
        self.assertEqual(result["aggregate"], gate.NOT_APPLICABLE)

    def test_invalid_expected_sha_is_infrastructure_error(self):
        result = gate.evaluate({"expected_sha": "abc", "required": ["Lint build files"], "checks": []})
        self.assertEqual(result["aggregate"], gate.INFRASTRUCTURE_ERROR)

    def test_cli_rejects_non_json_and_symlink(self):
        script = Path(__file__).resolve().parent / "evaluate_quality_gate.py"
        with tempfile.TemporaryDirectory() as tmp:
            text_path = Path(tmp) / "snap.txt"
            text_path.write_text("{}", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(text_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 3)
            real = Path(tmp) / "real.json"
            real.write_text(json.dumps(snapshot([
                check("Build x64 Release"),
                check("Lint build files"),
            ])), encoding="utf-8")
            link = Path(tmp) / "link.json"
            link.symlink_to(real)
            proc = subprocess.run(
                [sys.executable, str(script), str(link)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 3)

    def test_cli_exit_codes(self):
        script = Path(__file__).resolve().parent / "evaluate_quality_gate.py"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "snap.json"
            path.write_text(json.dumps(snapshot([
                check("Build x64 Release", "skipped"),
                check("Lint build files"),
            ])), encoding="utf-8")
            proc = subprocess.run([sys.executable, str(script), str(path)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["aggregate"], gate.NOT_RUN)


if __name__ == "__main__":
    unittest.main()
