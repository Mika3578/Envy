#!/usr/bin/env python3
"""Regression tests for check-md-links.py (offline; throw-away git repo)."""

from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import time
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_md_links", HERE / "check-md-links.py")
links = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(links)

TARGET = """# Title

## 🎯 Language Standards

## GitHub `pull_request_target` policy

## Notes

## Notes

<a id="custom-anchor"></a>

Setext heading
--------------
"""


class MarkdownLinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.write("docs/target.md", TARGET)
        self.write("docs/sub/file.txt", "x\n")
        self.write("Services/zlib/README.md", "[gone](missing.md)\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", rel], check=True)

    def check(self, text):
        self.write("docs/page.md", text)
        return links.run(self.root, ["docs/page.md"])

    def test_existing_paths_and_directories_pass(self):
        self.assertEqual(self.check("[a](target.md) [b](sub/) [c](sub/file.txt) [d](/docs/target.md)\n"), [])

    def test_link_paths_do_not_depend_on_the_platform_separator(self):
        # On Windows str() of a nested Path uses "\\"; git and links use "/".
        self.write("docs/page.md", "[b](sub/) [c](sub/file.txt) [d](../docs/sub/)\n")
        with patch.object(links, "Path", PureWindowsPath):
            self.assertEqual(links.run(self.root, ["docs/page.md"]), [])

    def test_missing_path_fails(self):
        errors = self.check("see [a](nothere.md)\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("docs/page.md:1", errors[0])

    def test_link_leaving_the_repository_fails(self):
        self.assertIn("leaves the repository", self.check("[a](../../issues)\n")[0])

    def test_heading_slugs_follow_github(self):
        ok = ("[a](target.md#-language-standards) [b](target.md#github-pull_request_target-policy) "
              "[c](target.md#notes) [d](target.md#notes-1) [e](target.md#custom-anchor) "
              "[f](target.md#setext-heading) [g](target.md#title)\n")
        self.assertEqual(self.check(ok), [])
        self.assertEqual(len(self.check("[a](target.md#language-standards)\n")), 1)
        self.assertEqual(len(self.check("[a](target.md#notes-2)\n")), 1)

    def test_same_file_anchor(self):
        self.assertEqual(self.check("# Top\n\n[a](#top)\n"), [])
        self.assertEqual(len(self.check("# Top\n\n[a](#bottom)\n")), 1)

    def test_code_and_external_links_are_ignored(self):
        text = ("```md\n[a](missing.md)\n```\n"
                "`[b](missing.md)` [c](https://example.com/x.md) [d](mailto:a@b.c)\n"
                "[e](file.cpp#L10)\n")
        self.write("docs/file.cpp", "int x;\n")
        self.assertEqual(self.check(text), [])

    def test_reference_definitions_and_html_are_checked(self):
        self.assertEqual(len(self.check("[x][1]\n\n[1]: missing.md\n")), 1)
        self.assertEqual(len(self.check('<a href="missing.md">x</a>\n')), 1)
        self.assertEqual(self.check('[x][1]\n\n[1]: <target.md>\n<img src="sub/file.txt">\n'), [])

    def test_vendored_trees_are_skipped(self):
        self.write("docs/page.md", "ok\n")
        self.assertEqual(links.run(self.root), [])

    def test_code_spans_and_closing_hashes(self):
        self.assertEqual(links.strip_code_spans("a `x` b ``y ` z`` c"), "a  b  c")
        self.assertEqual(links.strip_code_spans("lone ` tick [a](b)"), "lone ` tick [a](b)")
        self.assertEqual(links.heading_text("## Title ##"), "Title")
        self.assertEqual(links.heading_text("## C# notes"), "C# notes")
        self.assertEqual(links.heading_text("#"), "")
        self.assertIsNone(links.heading_text("#hashtag"))
        self.assertIsNone(links.heading_text("    # indented code"))

    def test_hostile_lines_stay_linear(self):
        started = time.monotonic()
        hostile = ["`" * 5000 + "x", "# " + " " * 20000 + "#" * 20000 + "x",
                   "[" * 5000 + "](", "<a " + "x" * 20000, "`a``" * 10000, "[a](" * 4000,
                   "[a](" + "(" * 20000, "[a](<" * 4000, '[a](x "' * 4000, "[a](x" * 4000]
        for line in hostile:
            links.anchors(line)
            list(links.link_targets(line))
        self.assertLess(time.monotonic() - started, 2.0)

    def test_balanced_parentheses_in_destinations(self):
        self.write("docs/a(b).md", "x\n")
        self.assertEqual(self.check("[a](a(b).md) [w](https://example.com/Foo_(bar))\n"), [])
        self.assertEqual(len(self.check("[a](missing(b).md)\n")), 1)
        # Nested parentheses: reported, not skipped.
        self.write("docs/a(b(c)).md", "x\n")
        self.assertEqual(self.check("[a](a(b(c)).md)\n"), [])
        errors = self.check("[x](missing(a(b)).md)\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("missing(a(b)).md", errors[0])
        # Titles, angle brackets and unclosed links.
        self.assertEqual(list(links.inline_links('[a](t.md "t") [b](<s p.md>) [c](u.md \'v\')')),
                         ["t.md", "<s p.md>", "u.md"])
        self.assertEqual(list(links.inline_links("[a](open.md [b](x y [c](<z")), [])

    def test_link_like_text_inside_a_link_is_not_a_link(self):
        # The scan resumes after the closing ")": a destination or title that holds
        # `[b](c)` adds no target, and adjacent links are all found.
        inline = links.inline_links
        self.assertEqual(list(inline("[x](<a[b](c).md>)")), ["<a[b](c).md>"])
        self.assertEqual(list(inline('[a](t.md "see [b](c)")')), ["t.md"])
        self.assertEqual(list(inline("[a](t.md 'see [b](c)')")), ["t.md"])
        self.assertEqual(list(inline('[a](t.md "say \\"[b](c)\\"")')), ["t.md"])
        self.assertEqual(list(inline("[a](x.md)[b](y.md) [c](z.md)")), ["x.md", "y.md", "z.md"])
        # A title that never closes is not a link, so the text after it is read.
        self.assertEqual(list(inline('[a](t.md "open [b](y.md)')), ["y.md"])
        self.write("docs/a[b](c).md", "x\n")
        self.write("docs/a(b).md", "x\n")
        self.assertEqual(self.check("[x](<a[b](c).md>) [t](a(b).md \"[y](missing.md)\")\n"), [])

    def test_fence_with_info_string_does_not_close(self):
        text = "```\n```md\n[a](missing.md)\n```\n[b](missing.md)\n"
        errors = self.check(text)
        self.assertEqual(len(errors), 1)
        self.assertIn("docs/page.md:5", errors[0])

    def test_untracked_target_fails(self):
        (self.root / "docs/untracked.md").write_text("x\n", encoding="utf-8")
        self.assertEqual(len(self.check("[a](untracked.md)\n")), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
