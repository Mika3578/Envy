#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pull-request policy: title, Squash Commit Summary, docs and changelog.

Fails a pull request that
- has a title that is not `type(scope): summary` (scope optional);
- has no **Squash Commit Summary** of one to five filled bullets;
- changes a path in DOC_RULES without touching one of that rule's docs;
- is a feat/fix/perf/security/hotfix product change without a new
  `changelog.d/` fragment, adds a misnamed fragment, or edits CHANGELOG.md
  outside a release PR.
It also prints an advisory notice, never a failure, when the part of the
diff a reviewer reads (deletions and generated copies excluded) exceeds
SIZE_NOTICE_FILES files or SIZE_NOTICE_LINES changed lines.
A deliberate exception is one line in the PR body, which reviewers see:

    Docs: none - <why no document needs to change>
    Changelog: none - <why users see no change>

In CI the PR comes from $GITHUB_EVENT_PATH. Locally:

    python3 .github/scripts/check-pr-policy.py --title "fix(kad): ..." \\
        --body-file pr.md [--base <sha>] [--head HEAD]    # or --body-file - (stdin)
    python3 .github/scripts/check-pr-policy.py --self-check

`--self-check` proves every DOC_RULES document pattern still names a tracked
file, so renaming or deleting a document forces this map to follow.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

REPO_ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

_SPEC = importlib.util.spec_from_file_location("compile_changelog", HERE / "compile-changelog.py")
_changelog = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_changelog)
FRAGMENT = _changelog.FRAGMENT  # one definition of a valid fragment name

REV_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._/~^@{}-]{0,254}")
MAX_BODY_BYTES = 1 << 20
TYPES = ("feat", "fix", "docs", "refactor", "perf", "test", "build", "ci", "chore",
         "hotfix", "security", "deps", "revert")
TITLE_RE = re.compile(r"^(?P<type>%s)(?:\((?P<scope>[a-z0-9][a-z0-9._/, -]*)\))?!?: \S"
                      % "|".join(TYPES))
# Types whose product changes users notice, so they need a changelog fragment.
CHANGELOG_TYPES = {"feat", "fix", "perf", "security", "hotfix"}
RELEASE_SCOPES = {"release", "changelog"}
# Dependency bots write their own titles and bodies.
BOT_AUTHORS = {"dependabot[bot]", "renovate[bot]"}

PRODUCT_RE = re.compile(
    r"^(Envy|Services|Plugins|HashLib|TorrentEnvy|Unpacker|Installer|Skins|Data|"
    r"Languages|Remote|Schemas|SkinBuilder|Templates)/(?!tests/)")
EXCEPTION_RE = re.compile(r"(docs|changelog)[ \t]*:[ \t]*none\b", re.IGNORECASE)
EXCEPTION_DASHES = " \t-:\u2013\u2014"
SQUASH_HEADING_RE = re.compile(r"^#{2,3}\s+Squash Commit Summary\s*$", re.IGNORECASE | re.MULTILINE)
NEXT_HEADING_RE = re.compile(r"^#{1,3}\s+\S", re.MULTILINE)
TEMPLATE_ISSUE_LINE = "`Fixes #...` / `Closes #...`"
# Advisory review-size notice. Google's eng-practices call about 100 changed
# lines usual and 1,000 too large, and count files too; the notice sits between.
SIZE_NOTICE_FILES = 25
SIZE_NOTICE_LINES = 400
GENERATED_RE = re.compile(r"^(?:\.claude/(?:rules|skills)/|\.github/instructions/)")


class DocRule(NamedTuple):
    name: str
    paths: str  # regex on the changed path
    docs: tuple[str, ...]  # globs; touching any one satisfies the rule


# A change to `paths` must touch one of `docs`, or the PR body says
# `Docs: none - <reason>`. Keep the list short: each rule costs every PR that
# matches it one decision.
DOC_RULES = (
    DocRule("CI workflows, actions and scripts",
            r"^\.github/(workflows|actions|scripts)/(?!.*\.selftest\.)",
            ("AGENTS.md", ".agents/skills/*/SKILL.md", "docs/10_dev/*.md", "docs/DECISIONS.md",
             "docs/00_index/*.md", "docs/TESTING.md")),
    DocRule("repository settings and rulesets",
            r"^\.github/(rulesets/|settings\.yml$|CODEOWNERS$|labeler\.yml$|dependabot\.yml$)",
            ("AGENTS.md", "docs/10_dev/*.md", "docs/LABELS.md", "docs/DECISIONS.md",
             "docs/00_index/*.md", ".github/CONTRIBUTING.md")),
    DocRule("build system and dependencies",
            r"^(Visual Studio/[^/]+\.sln$|CMakeLists\.txt$|CMakePresets\.json$|cmake/|"
            r"Directory\.Build\.props$|build_all\.ps1$|vcpkg(-configuration)?\.json$)",
            ("docs/10_dev/build.md", "docs/10_dev/development-environment.md",
             "docs/10_dev/cloud-agent-linux.md", "docs/10_dev/dependency-automation.md",
             "docs/DEPENDENCIES.md", "docs/SETUP.md", "docs/20_arch/PORTABILITY_PLAN.md")),
    DocRule("Remote web interface and API",
            r"^Remote/(?!tests/)",
            ("Remote/README.md", "Remote/api-specification.md", "docs/20_arch/remote-api.md",
             "docs/API.md", "docs/api/*", "docs/50_user/*.md")),
    DocRule("product code",
            PRODUCT_RE.pattern,
            ("**/*.md",)),
)


def glob_regex(pattern: str) -> re.Pattern[str]:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], check=True,
                          capture_output=True, text=True, encoding="utf-8", errors="replace").stdout


def commit(rev: str) -> str:
    """Resolve a revision to a commit SHA; never pass user text to git as an option."""
    if not REV_RE.fullmatch(rev):
        raise ValueError(f"not a revision: {rev!r}")
    return git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}").strip()


def changed_files(base: str, head: str) -> list[tuple[str, str]]:
    """(status letter, path) for base...head; a rename yields both paths.

    -z keeps paths verbatim: without it git quotes non-ASCII and special names.
    """
    out = []
    fields = git("diff", "--name-status", "-z", "-M", "--no-color", f"{base}...{head}").split("\0")
    i = 0
    while i < len(fields) and fields[i]:
        status = fields[i][:1]
        if status in "RC":
            old, new = fields[i + 1], fields[i + 2]
            if status == "R":
                out.append(("D", old))
            out.append(("A", new))
            i += 3
        else:
            out.append((status, fields[i + 1]))
            i += 2
    return out


def review_size(base: str, head: str) -> tuple[int, int]:
    """(files, changed lines) a reviewer reads: deletions and generated copies excluded."""
    fields = git("diff", "--numstat", "-z", "-M", "--diff-filter=d", "--no-color",
                 f"{base}...{head}").split("\0")
    files = lines = 0
    i = 0
    while i < len(fields) and fields[i]:
        added, removed, path = fields[i].split("\t", 2)
        i += 1
        if not path:  # rename: the old and new paths follow
            path, i = fields[i + 1], i + 2
        if GENERATED_RE.match(path):
            continue
        files += 1
        lines += sum(int(n) for n in (added, removed) if n.isdigit())
    return files, lines


def size_notice(files: int, lines: int) -> list[str]:
    if files <= SIZE_NOTICE_FILES and lines <= SIZE_NOTICE_LINES:
        return []
    return [f"review size: {files} files, {lines} changed lines (deletions and generated "
            f"copies not counted), above the {SIZE_NOTICE_FILES}-file or {SIZE_NOTICE_LINES}-line "
            "guide: split the PR, or say in the body's Reviewer guide why it is one change "
            "(advisory, envy-pr-workflow 'Size and splitting')"]


def exceptions(body: str) -> dict[str, str]:
    """`Docs: none - <reason>` / `Changelog: none - <reason>` lines with a real reason."""
    found = {}
    for line in body.splitlines():
        line = line.strip().lstrip("-*").lstrip()
        match = EXCEPTION_RE.match(line)
        if not match:
            continue
        reason = line[match.end():].lstrip(EXCEPTION_DASHES).strip()
        placeholder = reason.startswith("<") and reason.endswith(">")
        if len(reason) >= 3 and not placeholder and reason.strip("."):
            found[match.group(1).lower()] = reason
    return found


def check_title(title: str) -> list[str]:
    if TITLE_RE.match(title.strip()):
        return []
    return [f"title '{title}' is not 'type(scope): summary' with type in {', '.join(TYPES)}"]


def check_squash_summary(body: str) -> list[str]:
    """The envy-pr-workflow format: an optional issue line, then 1-5 bullets."""
    match = SQUASH_HEADING_RE.search(body)
    if not match:
        return ["PR body has no '## Squash Commit Summary' section (see the PR template)"]
    rest = body[match.end():]
    end = NEXT_HEADING_RE.search(rest)
    section = rest[:end.start()] if end else rest
    errors = []
    bullets = [line.strip()[1:].strip() for line in section.splitlines()
               if line.strip()[:2] in ("- ", "* ")]
    # A template label left empty: "Root problem:", "Regression coverage (if any):".
    filled = [b for b in bullets if not b.startswith("[")
              and not (b.endswith(":") and b.count(":") == 1)]
    if any(b.startswith("[") for b in bullets):
        errors.append("Squash Commit Summary: remove the template checkboxes")
    if not filled:
        errors.append("Squash Commit Summary: write one to five bullets (root problem, resulting "
                      "behaviour, compatibility or security effect, regression coverage)")
    elif len(filled) > 5:
        errors.append(f"Squash Commit Summary: {len(filled)} bullets; keep one to five")
    empty = [b.split(":")[0] for b in bullets if b not in filled and not b.startswith("[")]
    if empty and filled:
        errors.append(f"Squash Commit Summary: fill or delete the empty template line(s): "
                      f"{', '.join(empty)}")
    if TEMPLATE_ISSUE_LINE in section:
        errors.append("Squash Commit Summary: replace the template 'Issue reference' line "
                      "with one reference or `None`")
    return errors


def check_docs(changes: list[tuple[str, str]], waived: bool) -> list[str]:
    paths = [path for _, path in changes]
    errors = []
    for rule in DOC_RULES:
        trigger = re.compile(rule.paths)
        hits = [p for p in paths if trigger.search(p)]
        if not hits:
            continue
        docs = [glob_regex(g) for g in rule.docs]
        if any(d.match(p) for p in paths for d in docs):
            continue
        if not waived:
            errors.append(
                f"{rule.name} changed ({hits[0]}{' and more' if len(hits) > 1 else ''}) but none of "
                f"{', '.join(rule.docs)} did: update the doc that describes it, or add "
                f"'Docs: none - <reason>' to the PR body")
    return errors


def check_changelog(changes: list[tuple[str, str]], pr_type: str, scope: str,
                    waived: bool, entries_changed: bool = True) -> list[str]:
    errors = []
    fragments = []
    for status, path in changes:
        if not path.startswith("changelog.d/") or status == "D" or path == "changelog.d/README.md":
            continue
        name = path[len("changelog.d/"):]
        if "/" in name or not FRAGMENT.match(name):
            errors.append(f"{path}: not a fragment name '<id>.<category>.md' "
                          f"(categories: {', '.join(_changelog.CATEGORIES)})")
        elif status == "A":
            fragments.append(path)
    scopes = {s.strip() for s in scope.split(",")} if scope else set()
    # The preamble (format links) may change in a policy PR; entries may not.
    if (any(path == "CHANGELOG.md" for _, path in changes) and entries_changed
            and not scopes & RELEASE_SCOPES):
        errors.append("CHANGELOG.md changed outside a release PR: add a changelog.d/ fragment instead "
                      "(changelog.d/README.md)")
    product = any(PRODUCT_RE.search(path) for _, path in changes)
    if product and pr_type in CHANGELOG_TYPES and not fragments and not waived:
        errors.append(f"{pr_type} PR changes product code without a changelog.d/ fragment: add one, or "
                      "'Changelog: none - <reason>' to the PR body")
    return errors


def changelog_entries(text: str) -> str:
    """CHANGELOG.md from its first `## ` heading on: everything but the preamble."""
    match = re.search(r"^## ", text, re.MULTILINE)
    return text[match.start():] if match else text


def changelog_entries_changed(base: str, head: str) -> bool:
    def show(rev: str) -> str:
        try:
            return git("show", f"{rev}:CHANGELOG.md")
        except subprocess.CalledProcessError:
            return ""
    merge_base = git("merge-base", base, head).strip()
    return changelog_entries(show(merge_base)) != changelog_entries(show(head))


def evaluate(title: str, body: str, author: str, changes: list[tuple[str, str]],
             entries_changed: bool = True) -> list[str]:
    if author in BOT_AUTHORS:
        return []
    errors = check_title(title)
    match = TITLE_RE.match(title.strip())
    pr_type = match.group("type") if match else ""
    scope = (match.group("scope") or "") if match else ""
    errors += check_squash_summary(body)
    waived = exceptions(body)
    errors += check_docs(changes, "docs" in waived)
    errors += check_changelog(changes, pr_type, scope, "changelog" in waived, entries_changed)
    return errors


def self_check(tracked: list[str]) -> list[str]:
    errors = []
    for rule in DOC_RULES:
        re.compile(rule.paths)
        for pattern in rule.docs:
            regex = glob_regex(pattern)
            if not any(regex.match(p) for p in tracked):
                errors.append(f"DOC_RULES '{rule.name}': '{pattern}' names no tracked file")
    if "changelog.d/README.md" not in tracked:
        errors.append("changelog.d/README.md is missing")
    return errors


def report(errors: list[str], notices: list[str] | None = None) -> int:
    in_ci = "GITHUB_ACTIONS" in os.environ
    notices = notices or []
    for notice in notices:
        print(f"::warning::{notice}" if in_ci else f"warning: {notice}")
    for error in errors:
        print(f"::error::{error}" if in_ci else f"error: {error}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("## PR policy\n\n")
            fh.write("".join(f"- {e}\n" for e in errors) if errors else "All PR policy checks passed.\n")
            fh.write("".join(f"- Note: {n}\n" for n in notices))
    if errors:
        print(f"{len(errors)} PR policy problem(s). Rules: AGENTS.md and "
              ".agents/skills/envy-pr-workflow/SKILL.md.", file=sys.stderr)
        return 1
    print("PR policy OK.")
    return 0


def read_body_file(name: str) -> str:
    """PR body from `-` (stdin) or a regular file under the repository or a temp dir."""
    if name == "-":
        return sys.stdin.read(MAX_BODY_BYTES)
    path = Path(name).resolve()
    roots = [REPO_ROOT.resolve(), Path(tempfile.gettempdir()).resolve()]
    roots += [Path(os.environ[v]).resolve() for v in ("RUNNER_TEMP", "TMPDIR") if os.environ.get(v)]
    if not any(path.is_relative_to(root) for root in roots) or not path.is_file():
        raise ValueError(f"--body-file must be '-' or a file under the repository or a temp dir: {name}")
    with path.open(encoding="utf-8") as fh:
        return fh.read(MAX_BODY_BYTES)


def read_event() -> dict | None:
    """The pull_request object of the Actions event ($GITHUB_EVENT_PATH)."""
    name = os.environ.get("GITHUB_EVENT_PATH")
    if not name:
        return None
    with open(name, encoding="utf-8") as fh:
        return json.load(fh).get("pull_request") or {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--title", help="local run: the PR title")
    parser.add_argument("--body-file", help="local run: the PR body ('-' for stdin)")
    parser.add_argument("--author", default="")
    parser.add_argument("--base", help="base commit (default: merge base with origin/develop)")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()

    if args.self_check:
        return report(self_check(git("ls-files").splitlines()))
    try:
        if args.title is not None:
            title, author = args.title, args.author
            body = read_body_file(args.body_file) if args.body_file else ""
            head = commit(args.head)
            base = commit(args.base) if args.base else git("merge-base", "origin/develop", head).strip()
        else:
            pr = read_event()
            if pr is None:
                parser.error("give --title and --body-file (local run), $GITHUB_EVENT_PATH, or --self-check")
                return 2
            if not pr:
                print("Not a pull_request event; nothing to check.")
                return 0
            title, body = pr.get("title") or "", pr.get("body") or ""
            author = (pr.get("user") or {}).get("login", "")
            base = commit(args.base or pr["base"]["sha"])
            head = commit(pr["head"]["sha"])
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        return report([f"cannot read the pull request: {exc}"])
    changes = changed_files(base, head)
    entries_changed = (any(path == "CHANGELOG.md" for _, path in changes)
                       and changelog_entries_changed(base, head))
    notices = [] if author in BOT_AUTHORS else size_notice(*review_size(base, head))
    return report(evaluate(title, body.replace("\r\n", "\n"), author, changes, entries_changed),
                  notices)


if __name__ == "__main__":
    sys.exit(main())
