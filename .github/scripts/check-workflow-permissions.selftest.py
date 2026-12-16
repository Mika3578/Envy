#!/usr/bin/env python3
"""Self-tests for check-workflow-permissions.py."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cwp", HERE / "check-workflow-permissions.py")
cwp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cwp)


def run(text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "wf.yml"
        path.write_text(text, encoding="utf-8")
        return cwp.check(path)


JOBS = "jobs:\n  a:\n    permissions:\n      contents: write\n    runs-on: ubuntu-latest\n"


class WorkflowPermissions(unittest.TestCase):
    def test_read_only_block_passes(self):
        self.assertEqual(run("on: push\npermissions:\n  contents: read # checkout\n  actions: read\n" + JOBS), [])

    def test_empty_and_read_all_pass(self):
        self.assertEqual(run("on: push\npermissions: {}\n" + JOBS), [])
        self.assertEqual(run("on: push\npermissions: read-all\n" + JOBS), [])

    def test_none_scope_passes(self):
        self.assertEqual(run("permissions:\n  contents: read\n  packages: none\n" + JOBS), [])

    def test_missing_fails(self):
        errors = run("on: push\n" + JOBS)
        self.assertEqual(len(errors), 1)
        self.assertIn("no top-level permissions", errors[0])

    def test_job_level_only_is_not_top_level(self):
        # The job's own block (indented) must not count as the top-level key.
        self.assertIn("no top-level permissions", run("on: push\n" + JOBS)[0])

    def test_write_scope_fails(self):
        errors = run("permissions:\n  contents: read\n  checks: write\n\n" + JOBS)
        self.assertEqual(len(errors), 1)
        self.assertIn("'checks: write'", errors[0])

    def test_quoted_and_commented_write_fails(self):
        self.assertTrue(run("permissions:\n  contents: 'write' # release\n" + JOBS))

    def test_write_all_and_inline_maps(self):
        self.assertTrue(run("permissions: write-all\n" + JOBS))
        self.assertTrue(run("permissions: { contents: read, issues: write }\n" + JOBS))
        self.assertEqual(run("permissions: { contents: read }\n" + JOBS), [])

    def test_block_ends_at_next_top_level_key(self):
        text = "permissions:\n  contents: read\n# note\nenv:\n  X: write\n" + JOBS
        self.assertEqual(run(text), [])

    def test_repository_workflows_pass(self):
        self.assertEqual(cwp.main([]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
