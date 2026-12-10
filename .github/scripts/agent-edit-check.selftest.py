#!/usr/bin/env python3
"""Regression tests for agent-edit-check.py (offline; throw-away git repo)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SPEC = importlib.util.spec_from_file_location("agent_edit_check", HERE / "agent-edit-check.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)

HEADER = b"// This file is part of Envy (getenvy.com) \xa9 2016-2026\r\n"


def git(repo, *args):
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True)


class EditCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "1+test@users.noreply.github.com")
        git(self.repo, "config", "user.name", "test")
        git(self.repo, "config", "commit.gpgsign", "false")
        git(self.repo, "config", "core.autocrlf", "false")
        self.files = {
            "Envy/Sample.cpp": HEADER + b"int a;\r\nint b;\r\n",
            "docs/note.md": b"# Note\n\nText.\n",
            "Envy/Bom.h": b"\xef\xbb\xbf#pragma once\r\n",
            "Services/zlib/zlib.h": b"/* zlib */\n",
        }
        for rel, data in self.files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "init")

    def tearDown(self):
        self.tmp.cleanup()

    def run_hook(self, rel, data=None):
        path = self.repo / rel
        if data is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        payload = {"tool_name": "Edit", "tool_input": {"file_path": str(path)}, "cwd": str(self.repo)}
        return subprocess.run(
            [sys.executable, str(HERE / "agent-edit-check.py")],
            input=json.dumps(payload), capture_output=True, text=True, check=False,
        )

    def test_clean_edit_passes(self):
        result = self.run_hook("Envy/Sample.cpp", HEADER + b"int a;\r\nint c;\r\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_new_file_passes(self):
        result = self.run_hook("Envy/New.cpp", b"int x;\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_line_ending_change(self):
        result = self.run_hook("Envy/Sample.cpp", HEADER + b"int a;\nint b;\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CRLF", result.stderr)
        result = self.run_hook("docs/note.md", b"# Note\r\n\r\nText.\r\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("LF line endings", result.stderr)

    def test_bom_removed(self):
        result = self.run_hook("Envy/Bom.h", b"#pragma once\r\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("BOM", result.stderr)

    def test_replacement_character_introduced(self):
        result = self.run_hook("Envy/Sample.cpp", HEADER + b"int a; // \xef\xbf\xbd\r\nint b;\r\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("U+FFFD", result.stderr)

    def test_copyright_header_rewritten(self):
        result = self.run_hook("Envy/Sample.cpp", HEADER.replace(b"\xa9", b"\xc2\xa9") + b"int a;\r\nint b;\r\n")
        self.assertEqual(result.returncode, 2)

    def test_vendored_tree(self):
        result = self.run_hook("Services/zlib/zlib.h", b"/* zlib patched */\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("vendored", result.stderr)

    def test_outside_repository_and_bad_payload(self):
        with tempfile.NamedTemporaryFile(suffix=".cpp") as outside:
            payload = {"tool_input": {"file_path": outside.name}}
            result = subprocess.run(
                [sys.executable, str(HERE / "agent-edit-check.py")],
                input=json.dumps(payload), capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0)
        junk = subprocess.run([sys.executable, str(HERE / "agent-edit-check.py")], input="{", capture_output=True, text=True, check=False)
        self.assertEqual(junk.returncode, 0)

    def run_payload(self, payload):
        return subprocess.run(
            [sys.executable, str(HERE / "agent-edit-check.py")],
            input=json.dumps(payload), capture_output=True, text=True, check=False,
        )

    def test_bare_file_path_payload(self):
        path = self.repo / "Envy/Bom.h"
        path.write_bytes(b"#pragma once\r\n")
        self.assertEqual(self.run_payload({"file_path": str(path)}).returncode, 2)

    def test_cursor_payload_gets_additional_context(self):
        path = self.repo / "Envy/Bom.h"
        path.write_bytes(b"#pragma once\r\n")
        result = self.run_payload({"cursor_version": "2.0", "tool_name": "Write",
                                   "tool_input": {"file_path": str(path)}, "cwd": str(self.repo)})
        self.assertEqual(result.returncode, 0)
        self.assertIn("BOM", json.loads(result.stdout)["additional_context"])
        clean = self.run_payload({"cursor_version": "2.0", "tool_name": "Write",
                                  "tool_input": {"file_path": str(self.repo / "Envy/Clean.cpp")}})
        self.assertEqual((clean.returncode, clean.stdout), (0, ""))

    def test_codex_apply_patch_payload(self):
        (self.repo / "Services/zlib/zlib.h").write_bytes(b"/* zlib edited */\n")
        (self.repo / "Envy/Bom.h").write_bytes(b"#pragma once\r\n")
        patch = (
            "*** Begin Patch\n"
            "*** Update File: Services/zlib/zlib.h\n@@\n-/* zlib */\n+/* zlib edited */\n"
            "*** Update File: Envy/Bom.h\n@@\n-x\n+y\n"
            "*** Delete File: Envy/Gone.cpp\n"
            "*** End Patch\n"
        )
        result = self.run_payload({"hook_event_name": "PostToolUse", "tool_name": "apply_patch",
                                   "tool_input": {"command": patch}, "cwd": str(self.repo)})
        self.assertEqual(result.returncode, 2)
        self.assertIn("Services/zlib/zlib.h", result.stderr)
        self.assertIn("Envy/Bom.h", result.stderr)
        self.assertNotIn("Gone.cpp", result.stderr)
        shell = self.run_payload({"tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(self.repo)})
        self.assertEqual(shell.returncode, 0)

    def test_moved_file_keeps_the_baseline_of_its_source(self):
        (self.repo / "Envy/Bom.h").unlink()
        (self.repo / "Envy/Moved.h").write_bytes(b"#pragma once\r\n")
        patch = (
            "*** Begin Patch\n"
            "*** Update File: Envy/Bom.h\n"
            "*** Move to: Envy/Moved.h\n@@\n-x\n+y\n"
            "*** End Patch\n"
        )
        result = self.run_payload({"tool_name": "apply_patch", "tool_input": {"command": patch},
                                   "cwd": str(self.repo)})
        self.assertEqual(result.returncode, 2)
        self.assertIn("Envy/Moved.h", result.stderr)
        self.assertIn("BOM", result.stderr)
        (self.repo / "Envy/Moved.h").write_bytes(b"\xef\xbb\xbf#pragma once\r\n")
        clean = self.run_payload({"tool_name": "apply_patch", "tool_input": {"command": patch},
                                  "cwd": str(self.repo)})
        self.assertEqual((clean.returncode, clean.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main(verbosity=1)
