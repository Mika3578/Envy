#!/usr/bin/env python3
"""Offline tests for the merge train gates (merge-train.py)."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("merge_train", SCRIPTS / "merge-train.py")
MT = importlib.util.module_from_spec(SPEC)
sys.modules["merge_train"] = MT  # dataclasses resolve annotations through sys.modules
SPEC.loader.exec_module(MT)

PID = "a" * 40
OTHER_PID = "b" * 40
SUMMARY_639 = """## Summary
Text.

## Squash Commit Summary
Paste this into the GitHub squash **Extended description** at merge
(`AGENTS.md` rule 16). Keep it short; do not copy the full PR body.

Issue reference: `Related to #162`

- Root problem: QRP RESET looped forever
  on sizes above 2^31.
- Resulting behavior: sizes are validated without a loop.
- Regression coverage: parser smoke tests.

## Checklist
- [x] Changes are scoped and reviewable
"""
TEMPLATE = (SCRIPTS.parent / "pull_request_template.md").read_text(encoding="utf-8")


def comment(login, *lines, marker=True):
    body = "\n".join(([MT.ATTEST_MARKER] if marker else []) + list(lines))
    return {"user": {"login": login}, "body": body}


def ready_facts(**changes):
    required = ["Build Win32 Release", "Build x64 Release", "Format Check", "SonarCloud Code Analysis"]
    facts = MT.Facts(number=1, title="fix(x): y", tier="M", attestation="validated", required=required,
                     checks={c: "success" for c in required},
                     windows_builds={c: True for c in MT.WINDOWS_BUILD_CONTEXTS})
    for key, value in changes.items():
        setattr(facts, key, value)
    return facts


class SquashSummaryTests(unittest.TestCase):
    def test_filled_section_becomes_commit_message(self):
        self.assertEqual(
            MT.parse_squash_summary(SUMMARY_639),
            "Related to #162.\n\n"
            "- Root problem: QRP RESET looped forever on sizes above 2^31.\n"
            "- Resulting behavior: sizes are validated without a loop.\n"
            "- Regression coverage: parser smoke tests.")

    def test_unfilled_template_is_rejected(self):
        with self.assertRaisesRegex(MT.TrainError, "no filled bullet"):
            MT.parse_squash_summary(TEMPLATE)

    def test_missing_section_is_rejected(self):
        with self.assertRaisesRegex(MT.TrainError, "no '## Squash Commit Summary'"):
            MT.parse_squash_summary("## Summary\n- a: b\n")

    def test_more_than_five_bullets_is_rejected(self):
        body = "## Squash Commit Summary\n" + "".join(f"- point {i}\n" for i in range(6))
        with self.assertRaisesRegex(MT.TrainError, "at most 5"):
            MT.parse_squash_summary(body)

    def test_none_reference_and_comments_are_dropped(self):
        body = "## Squash Commit Summary\n<!-- - hidden: x -->\nIssue reference: `None`\n- Root problem: x\n"
        self.assertEqual(MT.parse_squash_summary(body), "- Root problem: x")


class TierTests(unittest.TestCase):
    def test_tiers_follow_classifier_and_governance(self):
        self.assertEqual(MT.tier_for(["docs/10_dev/build.md"]), "L")
        self.assertEqual(MT.tier_for(["Envy/Settings.cpp"]), "M")
        self.assertEqual(MT.tier_for(["Envy/G2Packet.cpp", "docs/a.md"]), "H")
        self.assertEqual(MT.tier_for(["docs/a.md", ".github/workflows/build.yml"]), "G")
        self.assertEqual(MT.tier_for(["AGENTS.md"]), "G")

    def test_every_governance_path_is_tier_g_even_when_the_classifier_is_laxer(self):
        paths = sorted(MT.GOVERNANCE_FILES) + [p + "x.md" for p in MT.GOVERNANCE_PREFIXES]
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(MT.tier_for([path]), "G")

    def test_classifier_high_governance_paths_are_covered(self):
        for path in (".github/workflows/x.yml", ".github/scripts/x.py", ".github/rulesets/x.json",
                     ".github/settings.yml", "AGENTS.md"):
            with self.subTest(path=path):
                self.assertEqual(MT.classify_risk([path]), "high")
                self.assertTrue(MT.is_governance_path(path))


class AttestationTests(unittest.TestCase):
    def test_trusted_validation_counts(self):
        comments = [comment("owner", f"Runtime-validated: {PID}")]
        self.assertEqual(MT.attestation_state(comments, PID, {"owner"}), "validated")

    def test_untrusted_or_unmarked_comments_are_ignored(self):
        comments = [comment("someone", f"Runtime-validated: {PID}"),
                    comment("owner", f"Runtime-validated: {PID}", marker=False)]
        self.assertIsNone(MT.attestation_state(comments, PID, {"owner"}))

    def test_other_diff_does_not_count(self):
        comments = [comment("owner", f"Runtime-validated: {OTHER_PID}")]
        self.assertIsNone(MT.attestation_state(comments, PID, {"owner"}))

    def test_later_failure_revokes_validation(self):
        comments = [comment("owner", f"Runtime-validated: {PID}"), comment("owner", f"Runtime-failed: {PID}")]
        self.assertEqual(MT.attestation_state(comments, PID, {"owner"}), "failed")

    def test_not_needed_counts(self):
        comments = [comment("owner", f"Runtime-not-needed: {PID}")]
        self.assertEqual(MT.attestation_state(comments, PID, {"owner"}), "not-needed")


class ObjectIdTests(unittest.TestCase):
    def test_object_names_are_validated(self):
        self.assertEqual(MT.object_id("0" * 39 + "a"), "0" * 39 + "a")
        for bad in ("A" * 40, "a" * 39, "--upload-pack=x", "a" * 40 + "\n"):
            with self.subTest(value=bad), self.assertRaises(MT.TrainError):
                MT.object_id(bad)

    def test_api_paths_cannot_be_options(self):
        with self.assertRaises(MT.TrainError):
            MT.GitHub().api("--hostname=evil")


class EvaluateTests(unittest.TestCase):
    def assertAction(self, facts, action, reason=""):
        verdict = MT.evaluate(facts)
        self.assertEqual(verdict.action, action, verdict.reasons)
        self.assertIn(reason, " ".join(verdict.reasons))

    def test_verified_pr_merges(self):
        self.assertAction(ready_facts(), "merge")

    def test_tier_l_needs_no_attestation(self):
        self.assertAction(ready_facts(tier="L", attestation=None), "merge")

    def test_state_and_shape_blockers(self):
        self.assertAction(ready_facts(draft=True), "block", "Draft")
        self.assertAction(ready_facts(state="closed"), "block", "closed")
        self.assertAction(ready_facts(base_ref="main"), "block", "base is main")
        self.assertAction(ready_facts(same_repo=False), "block", "fork")

    def test_governance_is_skipped(self):
        self.assertAction(ready_facts(tier="G"), "skip", "tier G")

    def test_missing_or_failed_attestation_blocks(self):
        self.assertAction(ready_facts(attestation=None), "block", "missing")
        self.assertAction(ready_facts(tier="H", attestation="failed"), "block", "failed")

    def test_summary_and_threads_block(self):
        self.assertAction(ready_facts(summary_error="no filled bullet"), "block", "no filled bullet")
        self.assertAction(ready_facts(unresolved_threads=2), "block", "2 unresolved")

    def test_behind_branch_is_updated_first(self):
        self.assertAction(ready_facts(behind_by=3), "update", "3 commit(s) behind")

    def test_pending_and_failed_checks(self):
        facts = ready_facts()
        facts.checks["Format Check"] = "pending"
        self.assertAction(facts, "wait", "Format Check")
        del facts.checks["Format Check"]
        self.assertAction(facts, "wait", "Format Check")
        facts.checks["Format Check"] = "failure"
        self.assertAction(facts, "block", "Format Check=failure")

    def test_skipped_required_check_passes_except_windows_builds(self):
        facts = ready_facts()
        facts.checks["SonarCloud Code Analysis"] = "skipped"
        self.assertAction(facts, "merge")
        facts.checks["Build x64 Release"] = "skipped"
        self.assertAction(facts, "block", "Build x64 Release=skipped")

    def test_draft_deferral_build_blocks(self):
        self.assertAction(ready_facts(windows_builds={"Build x64 Release": True}), "block", "Build Win32 Release")

    def test_non_required_failure_and_mergeable_state_block(self):
        self.assertAction(ready_facts(other_failures=["Remote JS Security Tests=failure"]), "block", "Remote JS")
        self.assertAction(ready_facts(mergeable_state="dirty"), "block", "dirty")
        self.assertAction(ready_facts(mergeable_state="unstable"), "merge")


class PatchIdTests(unittest.TestCase):
    def test_patch_id_survives_a_develop_merge_but_not_a_pr_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def run(*args):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                                "-c", "commit.gpgsign=false", *args], cwd=repo, check=True,
                               capture_output=True)

            run("init", "-q", "-b", "develop")
            (repo / "a.txt").write_text("".join(f"line {i}\n" for i in range(40)))
            (repo / "b.txt").write_text("base\n")
            run("add", "."), run("commit", "-q", "-m", "base")
            run("checkout", "-q", "-b", "feature")
            lines = (repo / "a.txt").read_text().splitlines(keepends=True)
            lines[5] = "changed by the PR\n"
            (repo / "a.txt").write_text("".join(lines))
            run("commit", "-q", "-am", "pr change")
            before = MT.diff_patch_id("develop", "feature", cwd=repo)
            run("checkout", "-q", "develop")
            (repo / "b.txt").write_text("develop moved\n")
            run("commit", "-q", "-am", "develop change")
            run("checkout", "-q", "feature")
            run("merge", "-q", "--no-edit", "develop")
            self.assertEqual(MT.diff_patch_id("develop", "feature", cwd=repo), before)
            lines[30] = "second PR change\n"
            (repo / "a.txt").write_text("".join(lines))
            run("commit", "-q", "-am", "more pr change")
            self.assertNotEqual(MT.diff_patch_id("develop", "feature", cwd=repo), before)


class GateTests(unittest.TestCase):
    def test_draft_pull_request_passes_with_notice(self):
        with tempfile.TemporaryDirectory() as tmp:
            event = Path(tmp) / "event.json"
            event.write_text(json.dumps({"pull_request": {"number": 1, "draft": True}}))
            env = {"GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "o/r"}
            with patch.dict(os.environ, env):
                self.assertEqual(MT.main(["gate"]), 0)


if __name__ == "__main__":
    unittest.main()
