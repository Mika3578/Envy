#!/usr/bin/env python3
"""Offline tests for the merge train gates (merge-train.py)."""

import contextlib
import importlib.util
import io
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


def run_in_legacy_locale(code: str, *args) -> str:
    """Run code in a Python whose pipes use a non-UTF-8 locale encoding.

    Windows Python before 3.15 decodes subprocess output with the ANSI code
    page; a C locale with UTF-8 mode off reproduces that on Linux.
    """
    env = dict(os.environ, LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
    proc = subprocess.run([sys.executable, "-X", "utf8=0", "-c", code, *map(str, args)], env=env,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise AssertionError(proc.stderr)
    return proc.stdout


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

    def test_the_classifier_bash_reads_this_platform_paths(self):
        bash = MT.find_bash()
        result = subprocess.run([bash, "-c", 'test -f "$1" && echo found', "bash", str(MT.CLASSIFIER)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.stdout.strip(), "found", (bash, result.stderr))

    def test_find_bash_prefers_git_for_windows_over_the_wsl_launcher(self):
        # On Windows a bare "bash" reaches System32\bash.exe (WSL) before PATH.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            system32 = root / "Windows" / "System32"
            system32.mkdir(parents=True)
            (system32 / "bash.exe").write_text("")
            git_bash = root / "Git" / "bin" / "bash.exe"
            git_bash.parent.mkdir(parents=True)
            git_bash.write_text("")
            exec_path = str(root / "Git" / "mingw64" / "libexec" / "git-core") + "\n"

            def find():
                with patch.dict(MT.os.environ, {"SystemRoot": str(root / "Windows")}), \
                        patch.object(MT, "git", return_value=exec_path), \
                        patch.object(MT.shutil, "which", return_value=str(system32 / "bash.exe")):
                    return MT.find_bash(windows=True)

            self.assertEqual(find(), str(git_bash))
            git_bash.unlink()
            with self.assertRaises(MT.TrainError):
                find()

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

    def test_collect_change_paths_includes_renames(self):
        paths = MT.collect_change_paths([
            {"filename": "docs/a.md"},
            {"filename": "Envy/New.cpp", "previous_filename": "Envy/QueryHashTable.cpp"},
        ])
        self.assertEqual(paths, ["docs/a.md", "Envy/New.cpp", "Envy/QueryHashTable.cpp"])

    def test_coherent_attestation_requires_head_and_evidence(self):
        head = "a" * 40
        body = (f"{MT.ATTEST_MARKER}\nRuntime-validated: {PID}\n\nHead: {head}\n"
                f"Evidence-kind: human\nProvenance: https://example.test/job/1\n"
                f"Evidence: launched Envy once\n")
        comments = [{"user": {"login": "owner"}, "body": body}]
        self.assertEqual(
            MT.attestation_state(comments, PID, {"owner"}, head=head, require_coherent=True),
            "validated")
        self.assertIsNone(
            MT.attestation_state(comments, PID, {"owner"}, head="b" * 40, require_coherent=True))
        incomplete = [{"user": {"login": "owner"},
                       "body": f"{MT.ATTEST_MARKER}\nRuntime-validated: {PID}\n"}]
        self.assertIsNone(
            MT.attestation_state(incomplete, PID, {"owner"}, head=head, require_coherent=True))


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
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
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

    def test_patch_id_changes_when_only_whitespace_inside_a_literal_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def run(*args):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                                "-c", "commit.gpgsign=false", *args], cwd=repo, check=True,
                               capture_output=True)

            run("init", "-q", "-b", "develop")
            (repo / "a.cpp").write_text('const char* s = "x";\n')
            run("add", "."), run("commit", "-q", "-m", "base")
            ids = []
            for literal in ("hello world", "helloworld"):
                run("checkout", "-q", "-B", "feature", "develop")
                (repo / "a.cpp").write_text(f'const char* s = "{literal}";\n')
                run("commit", "-q", "-am", literal)
                ids.append(MT.diff_patch_id("develop", "feature", cwd=repo))
            self.assertNotEqual(ids[0], ids[1])

    def test_patch_id_ignores_local_diff_settings(self):
        # An operator's Git configuration must not change the ID that CI computes.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            empty = Path(tmp) / "empty.gitconfig"
            empty.write_text("")
            # The fixture and the baseline ignore the developer's own global and system settings.
            isolated = dict(os.environ, GIT_CONFIG_GLOBAL=str(empty), GIT_CONFIG_NOSYSTEM="1")

            def run(*args):
                return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
                                       "-c", "commit.gpgsign=false", *args], cwd=repo, check=True,
                                      capture_output=True, env=isolated).stdout

            repo.mkdir()
            run("init", "-q", "-b", "develop")
            body = "".join(f"line {i}\n" for i in range(40))
            (repo / "src").mkdir()
            (repo / "src" / "a.c").write_text("int f() {\n  return 1;\n}\n\n" + body)
            (repo / "old name.txt").write_text(body)
            (repo / "é.txt").write_text(body)
            (repo / "s.txt").write_text("c\nb\nx\na\na\na\nc\na\n")  # myers and histogram differ here
            run("add", "."), run("commit", "-q", "-m", "base")
            run("checkout", "-q", "-b", "feature")
            (repo / "src" / "a.c").write_text("int f() {\n  return 1;\n}\n\nint h() {\n\n  return 3;\n}\n\n"
                                              + body.replace("line 20", "line twenty"))
            run("mv", "old name.txt", "new name.txt")
            (repo / "é.txt").write_text(body + "more\n")
            (repo / "s.txt").write_text("b\na\na\nx\nx\na\nb\na\n")
            run("add", "-A"), run("commit", "-q", "-m", "feature")
            expected = MT.diff_patch_id("develop", "feature", cwd=repo)
            # Baseline is the same pinned diff-tree form the train uses. Do not
            # compare against an unpinned `git diff --binary`: Git 2.43 and
            # 2.56 can disagree on that porcelain while the pinned form stays
            # stable. Requires Git 2.40+ for `patch-id --verbatim`.
            merge_base = subprocess.run(
                ["git", "-C", str(repo), "merge-base", "develop", "feature"],
                capture_output=True, check=True, env=isolated).stdout.decode().strip()
            pinned = ("-c", "core.quotePath=true", "-c", "diff.suppressBlankEmpty=false",
                      "-c", "diff.renameLimit=1000")
            inert = ("--text", "--no-textconv", "--no-ext-diff", "--diff-algorithm=myers")
            diff = subprocess.run(
                ["git", "-C", str(repo), *pinned, "diff-tree", "-r", "-p", "-M", *inert,
                 "--full-index", merge_base, "feature"],
                capture_output=True, check=True, env=isolated).stdout
            default = subprocess.run(["git", "patch-id", "--verbatim"], capture_output=True,
                                     check=True, input=diff, env=isolated).stdout
            self.assertEqual(default.decode().split()[0], expected)
            for key, value in (("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true"), ("diff.context", "5"),
                               ("diff.renames", "false"), ("core.quotePath", "false"),
                               ("diff.suppressBlankEmpty", "true"), ("diff.algorithm", "histogram"),
                               ("diff.relative", "true"), ("diff.external", "false")):
                run("config", key, value)
                try:
                    self.assertEqual(MT.diff_patch_id("develop", "feature", cwd=repo), expected, key)
                finally:
                    run("config", "--unset", key)
            # Local attributes: a binary file or a diff driver must not change the ID either.
            info = repo / ".git" / "info" / "attributes"
            info.parent.mkdir(exist_ok=True)
            user_attributes = Path(tmp) / "attributes"
            user_attributes.write_text("*.c binary\n")
            for name, attributes, config in (
                    ("core.attributesFile binary", "", ("core.attributesFile", str(user_attributes))),
                    ("info/attributes -diff", "*.txt -diff\n", None),
                    ("driver binary", "*.c diff=drv\n", ("diff.drv.binary", "true")),
                    ("driver algorithm", "s.txt diff=drv\n", ("diff.drv.algorithm", "histogram"))):
                info.write_text(attributes)
                if config:
                    run("config", *config)
                try:
                    self.assertEqual(MT.diff_patch_id("develop", "feature", cwd=repo), expected, name)
                finally:
                    info.write_text("")
                    if config:
                        run("config", "--unset", config[0])




class CommandLineTests(unittest.TestCase):
    def test_the_command_comes_first(self):
        # The agents' permission rules match "merge-train.py run" and "merge-train.py attest".
        for argv in (["--trusted", "x", "run", "--order", "1", "--execute"],
                     ["--trusted=x", "attest", "--pr", "1", "--result", "validated", "--evidence", "e", "--execute"],
                     ["--", "run", "--order", "1", "--execute"]):
            with self.subTest(argv=argv), patch.object(MT, "cmd_train", side_effect=AssertionError("ran")), \
                    patch.object(MT, "cmd_attest", side_effect=AssertionError("ran")), \
                    contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                MT.main(argv)
            self.assertEqual(stop.exception.code, 2)
            self.assertIn("the command comes first", err.getvalue())

    def test_trusted_goes_after_the_command(self):
        with patch.object(MT, "cmd_train", return_value=0) as train:
            self.assertEqual(MT.main(["plan", "--order", "1", "--trusted", "a,b"]), 0)
        self.assertEqual(train.call_args.args[0].trusted, "a,b")


class LegacyLocaleTests(unittest.TestCase):
    def test_git_and_gh_output_decode_as_utf8_in_any_locale(self):
        # PR bodies hold emoji: U+1F50D ends in byte 0x8D, which cp1252 cannot decode.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "caf\u00e9.txt").write_text("x\n")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            fake_gh = Path(tmp) / "fake_gh.py"
            fake_gh.write_text("import sys\n"
                               "sys.stdout.buffer.write('{\"title\": \"\\U0001f50d caf\\u00e9\"}'.encode())\n")
            code = ("import importlib.util, subprocess, sys\nfrom pathlib import Path\n"
                    "spec = importlib.util.spec_from_file_location('merge_train', sys.argv[1])\n"
                    "mt = importlib.util.module_from_spec(spec); sys.modules['merge_train'] = mt\n"
                    "spec.loader.exec_module(mt)\n"
                    "real = subprocess.run\n"
                    "def run(cmd, *a, **k):\n"
                    "    if cmd[0] == 'gh':\n"
                    "        cmd = [sys.executable, sys.argv[3], *cmd[1:]]\n"
                    "    return real(cmd, *a, **k)\n"
                    "subprocess.run = run\n"
                    "print(ascii(mt.git('-c', 'core.quotePath=false', 'ls-files', cwd=Path(sys.argv[2]))))\n"
                    "print(ascii(mt.GitHub().api('pulls/1')))\n")
            out = run_in_legacy_locale(code, SCRIPTS / "merge-train.py", repo, fake_gh)
        self.assertIn("'caf\\xe9.txt\\n'", out)
        self.assertIn("{'title': '\\U0001f50d caf\\xe9'}", out)


class CheckIssuerTests(unittest.TestCase):
    """A required context pinned to an app counts only that app's check runs, as GitHub does."""

    ACTIONS, OTHER = 15368, 4242
    SHA = "c" * 40

    class FakeGitHub:
        def __init__(self, runs, statuses, issuers):
            self.runs, self.statuses, self.issuers = runs, statuses, issuers

        def paged(self, path, key=None):
            return self.runs

        def api(self, path, method="GET", body=None):
            if path.startswith("commits/") and "/statuses" in path:
                return self.statuses
            if path.startswith("actions/jobs/"):
                return {"labels": ["windows-latest"]}
            raise AssertionError(path)

    def check_run(self, name, conclusion, app_id, minute):
        slug = "github-actions" if app_id == self.ACTIONS else "other-app"
        return {"id": minute + 1, "name": name, "status": "completed", "conclusion": conclusion,
                "started_at": f"2026-12-09T20:{minute:02d}:00Z", "app": {"id": app_id, "slug": slug}}

    def states(self, runs, statuses=(), issuers=None):
        gh = self.FakeGitHub(runs, list(statuses), issuers or {"Format Check": {self.ACTIONS}})
        return MT.check_states(gh, self.SHA, sorted(gh.issuers))

    def test_later_success_from_another_app_does_not_hide_a_failure(self):
        checks, _, other = self.states([self.check_run("Format Check", "failure", self.ACTIONS, 1),
                                        self.check_run("Format Check", "success", self.OTHER, 2)])
        self.assertEqual(checks, {"Format Check": "failure"})
        self.assertEqual(other, [])

    def test_failed_run_from_another_app_is_reported(self):
        checks, _, other = self.states([self.check_run("Format Check", "success", self.ACTIONS, 1),
                                        self.check_run("Format Check", "failure", self.OTHER, 2)])
        self.assertEqual(checks, {"Format Check": "success"})
        self.assertEqual(other, ["Format Check (other-app)=failure"])

    def test_windows_build_from_another_app_is_not_proof(self):
        name = "Build x64 Release"
        checks, windows, _ = self.states([self.check_run(name, "success", self.OTHER, 1)],
                                         issuers={name: {self.ACTIONS}})
        self.assertEqual((checks, windows), ({}, {}))
        facts = ready_facts(required=[name], checks=checks, windows_builds=windows)
        self.assertEqual(MT.evaluate(facts).action, "wait")

    def test_status_counts_only_for_an_unpinned_context(self):
        statuses = [{"context": "Format Check", "state": "success"}, {"context": "Legacy", "state": "success"}]
        checks, _, _ = self.states([], statuses, {"Format Check": {self.ACTIONS}, "Legacy": {None}})
        self.assertEqual(checks, {"Legacy": "success"})

    def test_required_contexts_record_the_pinned_app(self):
        rules = [{"type": "required_status_checks", "parameters": {"required_status_checks": [
            {"context": "Format Check", "integration_id": self.ACTIONS}, {"context": "Legacy"}]}}]
        gh = MT.GitHub()
        with patch.object(MT.GitHub, "api", return_value=rules):
            self.assertEqual(gh.required_contexts(), ["Format Check", "Legacy"])
        self.assertEqual(gh.issuers, {"Format Check": {self.ACTIONS}, "Legacy": {None}})


class TrainLoopTests(unittest.TestCase):
    """cmd_train: a dry run writes nothing; --execute stops at the first PR it cannot merge."""

    PR = {"head": {"sha": "c" * 40}, "title": "fix(x): y", "body": ""}

    def run_train(self, facts_by_number, argv, after_wait=None):
        calls = []

        def gather(gh, number, required, trusted):
            calls.append(("gather", number))
            return facts_by_number[number], self.PR

        def wait(gh, number, *rest):
            calls.append(("wait", number))
            facts = after_wait[number]
            return facts, MT.evaluate(facts), self.PR

        def merge(gh, number, pr):
            calls.append(("merge", number))
            return "d" * 40

        with patch.object(MT.GitHub, "required_contexts", return_value=[]), \
                patch.object(MT, "gather", side_effect=gather), \
                patch.object(MT, "wait_for_checks", side_effect=wait), \
                patch.object(MT, "update_branch", side_effect=lambda gh, n, sha: calls.append(("update", n))), \
                patch.object(MT, "squash_merge", side_effect=merge), \
                patch.object(MT, "wait_for_develop", side_effect=lambda *a, **k: calls.append(("develop",))), \
                contextlib.redirect_stdout(io.StringIO()):
            code = MT.main(argv)
        return code, calls

    def test_dry_run_and_plan_write_nothing(self):
        prs = {1: ready_facts(number=1, behind_by=2), 2: ready_facts(number=2)}
        for argv in (["run", "--order", "1,2", "--max", "5"], ["plan", "--order", "1,2", "--execute"]):
            code, calls = self.run_train(prs, argv)
            self.assertEqual(code, 0)
            self.assertEqual(calls, [("gather", 1), ("gather", 2)], argv)

    def test_execute_stops_at_the_first_pr_it_cannot_merge(self):
        prs = {1: ready_facts(number=1), 2: ready_facts(number=2, attestation=None), 3: ready_facts(number=3)}
        code, calls = self.run_train(prs, ["run", "--order", "1,2,3", "--execute", "--max", "5", "--no-wait-develop"])
        self.assertEqual(code, 1)
        self.assertEqual(calls, [("gather", 1), ("merge", 1), ("gather", 2)])

    def test_execute_updates_waits_then_merges_and_waits_for_develop(self):
        code, calls = self.run_train({1: ready_facts(number=1, behind_by=1)}, ["run", "--order", "1", "--execute"],
                                     after_wait={1: ready_facts(number=1)})
        self.assertEqual(code, 0)
        self.assertEqual(calls, [("gather", 1), ("update", 1), ("wait", 1), ("merge", 1), ("develop",)])

    def test_failed_checks_after_update_stop_the_train(self):
        failed = ready_facts(number=1)
        failed.checks["Build x64 Release"] = "failure"
        code, calls = self.run_train({1: ready_facts(number=1, behind_by=1), 2: ready_facts(number=2)},
                                     ["run", "--order", "1,2", "--execute", "--max", "5"], after_wait={1: failed})
        self.assertEqual(code, 1)
        self.assertEqual(calls, [("gather", 1), ("update", 1), ("wait", 1)])

    def test_governance_pr_is_skipped_without_stopping(self):
        prs = {1: ready_facts(number=1, tier="G"), 2: ready_facts(number=2)}
        code, calls = self.run_train(prs, ["run", "--order", "1,2", "--execute", "--no-wait-develop"])
        self.assertEqual(code, 0)
        self.assertEqual(calls, [("gather", 1), ("gather", 2), ("merge", 2)])


class DevelopWaitTests(unittest.TestCase):
    def runs(self, *conclusions):
        class FakeGitHub:
            def api(self, path):
                return {"workflow_runs": [{"name": f"wf{i}", "status": "completed", "conclusion": c}
                                          for i, c in enumerate(conclusions)]}
        return FakeGitHub()

    def test_cancelled_push_run_stops_the_train(self):
        with self.assertRaisesRegex(MT.TrainError, "wf1=cancelled"):
            MT.wait_for_develop(self.runs("success", "cancelled"), "a" * 40, timeout=60, interval=0, settle=0)

    def test_completed_push_runs_pass(self):
        MT.wait_for_develop(self.runs("success", "skipped"), "a" * 40, timeout=60, interval=0, settle=0)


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
