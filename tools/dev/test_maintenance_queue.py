# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline fixtures for the read-only work selector."""

import io
import json
import unittest
from unittest.mock import patch

import maintenance_queue as queue


def issue(number, *labels):
    return {"number": number, "title": f"Item {number}", "body": "",
            "labels": {"nodes": [{"name": label} for label in labels]}}


def pr(number, **fields):
    item = issue(number)
    item.update(headRefName=f"fix/item-{number}", headRefOid=f"{number:040x}",
                baseRefName="develop", isDraft=False, mergeable="MERGEABLE",
                files={"nodes": [{"path": "tests/shared.cpp"}]}, behind=0,
                reviewThreads={"nodes": []}, commits={"nodes": []})
    item.update(fields)
    return item


class SelectorTests(unittest.TestCase):
    def test_existing_work_first_except_critical_security(self):
        results = queue.rank([issue(1, "priority: P3"), pr(2), issue(3, "priority: P0", "type: security")])
        self.assertEqual([row["number"] for row in results], [3, 2, 1])
        self.assertIn("P0 security", results[0]["reason"])
        self.assertEqual(results[1]["head"], f"{2:040x}")

    def test_human_and_owned_items_have_named_fallback(self):
        manual = pr(1, labels={"nodes": [{"name": "needs-human"}]})
        rows = queue.rank([manual, pr(2), issue(3)], {2: "build-session"})
        self.assertEqual(rows[0]["number"], 3)
        self.assertIn("needs-human", rows[1]["blocked"])
        self.assertIn("build-session", rows[2]["blocked"])

    def test_dependency_and_overlap_do_not_depend_on_input_order(self):
        items = [pr(1, baseRefName="fix/item-2"), pr(2, isDraft=True), pr(3, body="Depends on #2.")]
        rows = queue.rank(items)
        self.assertEqual(queue.rank(items[::-1]), rows)
        self.assertEqual(rows[0]["number"], 2)
        self.assertEqual(rows[0]["overlaps"], [1, 3])
        self.assertTrue(all("#2" in row["blocked"] for row in rows[1:]))

    def test_references_and_cycles(self):
        rows = queue.rank([issue(1), pr(2, body="Fixes #1."), pr(3, body="Related to #1.")])
        self.assertEqual(rows[-1]["number"], 1)
        self.assertIn("#2", rows[-1]["blocked"])
        self.assertNotIn("#3", rows[-1]["blocked"])
        self.assertEqual(rows[1]["related"], [1])
        cycle = queue.rank([pr(1, body="Depends on #2"), pr(2, body="Depends on #1")])
        self.assertTrue(all(r["blocked"] for r in cycle))

    @patch("sys.argv", ["maintenance_queue.py", "--stdin", "--json"])
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_offline_input_and_reference_spacing(self, output):
        body = "Fixes  :  #1\nRelated to " + " " * 20000 + "text"
        with patch("sys.stdin", io.StringIO(json.dumps([issue(1), pr(2, body=body)]))):
            queue.main()
        self.assertIn("#2", json.loads(output.getvalue())[-1]["blocked"])

    def test_stale_success_never_supplies_current_check_state(self):
        item = pr(1, commits={"nodes": [{"commit": {
            "oid": "a" * 40, "statusCheckRollup": {"state": "SUCCESS"}}}]})
        self.assertEqual(queue.rank([item])[0]["checks"], "UNKNOWN")
        item["commits"]["nodes"][0]["commit"]["oid"] = item["headRefOid"]
        self.assertEqual(queue.rank([item])[0]["checks"], "SUCCESS")

    def test_output_is_inert_and_does_not_infer_completion(self):
        item = pr(3, title="one\n::warning::\x1b[31m", isDraft=True, behind=4,
                  reviewThreads={"nodes": [{"isResolved": False}], "pageInfo": {"hasNextPage": True}})
        row = queue.rank([item])[0]
        self.assertEqual(row["threads"], "1+")
        self.assertEqual(row["behind"], 4)
        self.assertNotIn("\n", row["title"])
        self.assertNotIn("\x1b", row["title"])
        self.assertNotIn("MERGE_READY", row["reason"])

    @patch.object(queue, "query")
    def test_collector_follows_cursors(self, query):
        query.side_effect = [
            {"issues": {"nodes": [issue(1)], "pageInfo": {"hasNextPage": True, "endCursor": "next"}}},
            {"issues": {"nodes": [issue(2)], "pageInfo": {"hasNextPage": False}}},
        ]
        self.assertEqual([i["number"] for i in queue.pages("issues")], [1, 2])
        self.assertEqual(query.call_args.args[-1], "next")


if __name__ == "__main__":
    unittest.main()
