#!/usr/bin/env python3
"""Regression tests for check-pr-policy.py (offline; throw-away git repo)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_pr_policy", HERE / "check-pr-policy.py")
policy = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(policy)

SQUASH = """## Summary
Text.

## Squash Commit Summary
Fixes #12.

- Root problem: the parser read past the buffer.
- Resulting behavior: short packets are rejected.

## Checklist
- [x] done
"""


def body(*extra: str) -> str:
    return SQUASH + "\n".join(extra) + "\n"


def run(title="fix(kad): bound the reader", text=None, changes=(), author="someone",
        entries_changed=True):
    return policy.evaluate(title, body() if text is None else text, author, list(changes),
                           entries_changed)


class TitleTests(unittest.TestCase):
    def test_valid_titles(self):
        for title in ("fix(kad): x", "docs: x", "feat(ui,remote)!: x", "ci(merge-train): x"):
            self.assertEqual(policy.check_title(title), [], title)

    def test_invalid_titles(self):
        for title in ("Fix kad", "fix(Kad): x", "fixes(kad): x", "fix(kad):x", "claude/foo: x"):
            self.assertEqual(len(policy.check_title(title)), 1, title)

    def test_dependency_bots_are_exempt(self):
        self.assertEqual(run("deps(npm)(deps-dev): bump", "", [("M", "Envy/a.cpp")],
                             author="dependabot[bot]"), [])


class SquashSummaryTests(unittest.TestCase):
    def test_filled_summary_passes(self):
        self.assertEqual(policy.check_squash_summary(SQUASH), [])

    def test_free_form_bullets_pass(self):
        text = "## Squash Commit Summary\n\nRelated to #3.\n- Decouple the version byte.\n"
        self.assertEqual(policy.check_squash_summary(text), [])

    def test_missing_section_fails(self):
        self.assertIn("no '## Squash Commit Summary'", policy.check_squash_summary("## Summary\n")[0])

    def test_unfilled_template_fails(self):
        template = (HERE.parents[1] / ".github" / "pull_request_template.md").read_text(encoding="utf-8")
        errors = policy.check_squash_summary(template)
        self.assertTrue(any("one to five bullets" in e for e in errors), errors)
        self.assertTrue(any("Issue reference" in e for e in errors), errors)

    def test_half_filled_template_names_empty_lines(self):
        text = "## Squash Commit Summary\n- Root problem: x overflowed.\n- Regression coverage (if any):\n"
        self.assertIn("Regression coverage", policy.check_squash_summary(text)[0])

    def test_more_than_five_bullets_fail(self):
        text = "## Squash Commit Summary\n" + "".join(f"- point {i}\n" for i in range(6))
        self.assertIn("keep one to five", policy.check_squash_summary(text)[0])

    def test_checkboxes_fail(self):
        text = "## Squash Commit Summary\n- Fixed the parser.\n- [ ] Tests\n"
        self.assertIn("checkboxes", policy.check_squash_summary(text)[0])


class DocsTests(unittest.TestCase):
    def test_workflow_change_needs_a_doc(self):
        errors = run("ci(build): x", changes=[("M", ".github/workflows/build.yml")])
        self.assertEqual(len(errors), 1)
        self.assertIn("CI workflows", errors[0])

    def test_matching_doc_satisfies_the_rule(self):
        self.assertEqual(run("ci(build): x", changes=[("M", ".github/workflows/build.yml"),
                                                       ("M", "docs/10_dev/pr-workflow.md")]), [])

    def test_selftest_only_change_needs_no_doc(self):
        self.assertEqual(run("test(ci): x", changes=[("M", ".github/scripts/x.selftest.py")]), [])

    def test_docs_exception_line(self):
        changes = [("M", ".github/workflows/build.yml")]
        self.assertEqual(run("ci(build): x", body("Docs: none - cache key only, no behaviour change"),
                             changes), [])
        self.assertEqual(run("ci(build): x", body("- docs: None — rename only"), changes), [])
        self.assertEqual(len(run("ci(build): x", body("Docs: none - <reason>"), changes)), 1)
        self.assertEqual(len(run("ci(build): x", body("Docs: none -"), changes)), 1)

    def test_exception_parsing(self):
        self.assertEqual(policy.exceptions("Docs: none - typo only\nChangelog: NONE \u2013 internal"),
                         {"docs": "typo only", "changelog": "internal"})
        self.assertEqual(policy.exceptions("* Docs:none:  renamed variable"), {"docs": "renamed variable"})
        for text in ("Docs: none - <reason>", "Docs: none - ...", "Docs: nonesense - x y z",
                     "See Docs: none - inline"):
            self.assertEqual(policy.exceptions(text), {}, text)

    def test_product_change_accepts_any_markdown(self):
        changes = [("M", "Envy/Kad.cpp"), ("A", "changelog.d/12.fixed.md")]
        self.assertEqual(run(changes=changes), [])

    def test_remote_tests_and_tests_tree_are_not_product(self):
        self.assertEqual(run("test(remote): x", changes=[("M", "Remote/tests/a.test.js"),
                                                          ("M", "tests/modules/test_a.cpp")]), [])


class ChangelogTests(unittest.TestCase):
    PRODUCT = ("M", "Envy/Kad.cpp")
    DOC = ("M", "docs/30_protocols/README.md")

    def test_user_visible_types_need_a_fragment(self):
        errors = run(changes=[self.PRODUCT, self.DOC])
        self.assertEqual(len(errors), 1)
        self.assertIn("changelog.d/", errors[0])

    def test_fragment_or_exception_satisfies(self):
        self.assertEqual(run(changes=[self.PRODUCT, ("A", "changelog.d/12.fixed.md")]), [])
        self.assertEqual(run(text=body("Changelog: none - log text only"),
                             changes=[self.PRODUCT, self.DOC]), [])

    def test_other_types_need_no_fragment(self):
        self.assertEqual(run("refactor(kad): x", changes=[self.PRODUCT, self.DOC]), [])

    def test_misnamed_fragment_fails(self):
        errors = run(changes=[self.PRODUCT, ("A", "changelog.d/12.bugfix.md")])
        self.assertTrue(any("not a fragment name" in e for e in errors), errors)

    def test_changelog_entries_only_in_release_prs(self):
        changes = [("M", "CHANGELOG.md"), self.DOC]
        self.assertEqual(len(run("docs: x", changes=changes)), 1)
        self.assertEqual(run("chore(release): x", changes=changes), [])
        self.assertEqual(run("docs: x", changes=changes, entries_changed=False), [])

    def test_changelog_entries_ignores_the_preamble(self):
        a = "# Changelog\n\nFormat 1.0.0\n\n## [Unreleased]\n- x\n"
        b = "# Changelog\n\nFormat 1.1.0\n\n## [Unreleased]\n- x\n"
        self.assertEqual(policy.changelog_entries(a), policy.changelog_entries(b))
        self.assertNotEqual(policy.changelog_entries(a), policy.changelog_entries(a + "- y\n"))


class SelfCheckTests(unittest.TestCase):
    def test_repository_map_is_current(self):
        tracked = subprocess.run(["git", "-C", str(HERE.parents[1]), "ls-files"], check=True,
                                 capture_output=True, text=True).stdout.splitlines()
        self.assertEqual(policy.self_check(tracked), [])

    def test_missing_doc_is_reported(self):
        errors = policy.self_check(["changelog.d/README.md"])
        self.assertTrue(any("docs/10_dev/build.md" in e for e in errors), errors)

    def test_glob_regex(self):
        self.assertTrue(policy.glob_regex("**/*.md").match("a/b/c.md"))
        self.assertTrue(policy.glob_regex("**/*.md").match("c.md"))
        self.assertFalse(policy.glob_regex("docs/*.md").match("docs/a/b.md"))


class SizeNoticeTests(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(policy.size_notice(policy.SIZE_NOTICE_FILES, policy.SIZE_NOTICE_LINES), [])
        self.assertEqual(len(policy.size_notice(policy.SIZE_NOTICE_FILES + 1, 1)), 1)
        self.assertEqual(len(policy.size_notice(1, policy.SIZE_NOTICE_LINES + 1)), 1)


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


class GitIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.saved_root = policy.REPO_ROOT
        policy.REPO_ROOT = self.root
        self.git("init", "-q", "-b", "develop")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "user.name", "test")
        self.write("CHANGELOG.md", "# Changelog\n\nFormat 1.0.0\n\n## [Unreleased]\n- x\n")
        self.write("Envy/old.cpp", "int a;\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")

    def tearDown(self):
        policy.REPO_ROOT = self.saved_root
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def test_renames_report_both_paths_and_preamble_edits_pass(self):
        self.git("mv", "Envy/old.cpp", "Envy/new.cpp")
        self.write("CHANGELOG.md", "# Changelog\n\nFormat 1.1.0\n\n## [Unreleased]\n- x\n")
        head = self.commit()
        changes = policy.changed_files(self.base, head)
        self.assertIn(("D", "Envy/old.cpp"), changes)
        self.assertIn(("A", "Envy/new.cpp"), changes)
        self.assertFalse(policy.changelog_entries_changed(self.base, head))

    def test_non_ascii_paths_are_not_quoted(self):
        self.write("docs/caf\u00e9 notes.md", "x\n")
        self.write("Envy/old.cpp", "int b;\n")
        head = self.commit()
        changes = policy.changed_files(self.base, head)
        self.assertIn(("A", "docs/caf\u00e9 notes.md"), changes)
        self.assertIn(("M", "Envy/old.cpp"), changes)

    def test_non_ascii_paths_survive_a_non_utf8_locale(self):
        self.write("docs/caf\u00e9 notes.md", "x\n")
        head = self.commit()
        code = ("import importlib.util, sys\nfrom pathlib import Path\n"
                "spec = importlib.util.spec_from_file_location('policy', sys.argv[1])\n"
                "p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)\n"
                "p.REPO_ROOT = Path(sys.argv[2])\n"
                "print(ascii(p.changed_files(sys.argv[3], sys.argv[4])))\n")
        out = run_in_legacy_locale(code, HERE / "check-pr-policy.py", self.root, self.base, head)
        self.assertIn("('A', 'docs/caf\\xe9 notes.md')", out)

    def test_review_size_skips_deletions_and_generated_copies(self):
        self.git("mv", "Envy/old.cpp", "Envy/new.cpp")
        self.write("Envy/added.cpp", "int a;\nint b;\n")
        self.write(".claude/rules/01-cpp.md", "generated\n" * 50)
        self.write(".github/instructions/01-cpp.instructions.md", "generated\n" * 50)
        self.commit()
        self.git("rm", "-q", "CHANGELOG.md")
        head = self.commit()
        # CHANGELOG.md deleted, generated copies and a pure rename add no lines.
        self.assertEqual(policy.review_size(self.base, head), (2, 2))

    def test_size_notice_is_advisory(self):
        self.write("docs/big.md", "line\n" * (policy.SIZE_NOTICE_LINES + 1))
        head = self.commit()
        status, output = self.main(["--title", "docs: x", "--body-file", "-", "--base", self.base,
                                    "--head", head], stdin=SQUASH)
        self.assertEqual(status, 0)
        self.assertIn("warning: review size: 1 files, 401 changed lines", output)
        self.assertIn("PR policy OK.", output)
        status, output = self.main(["--title", "docs: x", "--body-file", "-", "--base", self.base,
                                    "--head", head, "--author", "dependabot[bot]"], stdin=SQUASH)
        self.assertNotIn("review size", output)

    def test_event_file_end_to_end(self):
        self.write("Envy/old.cpp", "int b;\n")
        head = self.commit()
        event = self.root / "event.json"
        event.write_text(json.dumps({"pull_request": {
            "title": "fix(kad): x", "body": SQUASH, "user": {"login": "someone"},
            "base": {"sha": self.base}, "head": {"sha": head}}}), encoding="utf-8")
        status, output = self.main([], GITHUB_EVENT_PATH=str(event))
        self.assertEqual(status, 1)
        self.assertIn("product code changed", output)
        self.assertIn("changelog.d/ fragment", output)

    def main(self, args, stdin="", **env_vars):
        # Same output locally and in Actions (GITHUB_ACTIONS switches to ::error:: lines).
        env = {k: v for k, v in os.environ.items()
               if k not in ("GITHUB_ACTIONS", "GITHUB_STEP_SUMMARY", "GITHUB_EVENT_PATH")}
        env.update(env_vars)
        out = io.StringIO()
        argv = sys.argv
        sys.argv = ["check-pr-policy.py", *args]
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                    unittest.mock.patch.dict(os.environ, env, clear=True), \
                    unittest.mock.patch.object(sys, "stdin", io.StringIO(stdin)):
                status = policy.main()
        finally:
            sys.argv = argv
        return status, out.getvalue()

    def test_local_run_reads_stdin_and_rejects_option_like_revisions(self):
        self.write("docs/a.md", "x\n")
        head = self.commit()
        status, output = self.main(["--title", "docs: x", "--body-file", "-", "--base", self.base,
                                    "--head", head], stdin=SQUASH)
        self.assertEqual((status, output.strip()), (0, "PR policy OK."))
        status, output = self.main(["--title", "docs: x", "--body-file", "-",
                                    "--base=--output=/tmp/x", "--head", head], stdin=SQUASH)
        self.assertEqual(status, 1)
        self.assertIn("not a revision", output)

    def test_body_file_outside_repo_and_temp_is_refused(self):
        with self.assertRaises(ValueError):
            policy.read_body_file("/etc/hostname")
        body = self.root / "body.md"
        body.write_text(SQUASH, encoding="utf-8")
        self.assertEqual(policy.read_body_file(str(body)), SQUASH)


if __name__ == "__main__":
    unittest.main(verbosity=2)
