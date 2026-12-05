#!/usr/bin/env python3
"""Self-check for the independent SEARCH_RES reference encoder."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from encode_search_res import fixtures


class EncodeSearchResTests(unittest.TestCase):
    def test_valid_bodies_have_min_header_and_le_count(self) -> None:
        items = fixtures()
        one = items["valid_one_entry.bin"]
        self.assertGreaterEqual(len(one), 34)
        self.assertEqual(one[32:34], b"\x01\x00")
        two = items["valid_two_entries.bin"]
        self.assertEqual(two[32:34], b"\x02\x00")

    def test_manifest_sha_matches_regenerated_bytes(self) -> None:
        root = Path(__file__).resolve().parent
        manifest_path = root / "manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["provenance"], "executed_reference_encoder")
        regenerated = fixtures()
        for name, meta in manifest["fixtures"].items():
            data = regenerated[name]
            self.assertEqual(len(data), meta["size"], name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), meta["sha256"], name)
            on_disk = (root / name).read_bytes()
            self.assertEqual(on_disk, data, name)


if __name__ == "__main__":
    unittest.main()
