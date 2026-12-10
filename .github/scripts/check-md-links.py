#!/usr/bin/env python3
"""Offline check of relative links and anchors in tracked Markdown files.

Every `[text](target)`, `[id]: target` and `<a href>` whose target is a path
in this repository must name a tracked file or directory, and a `#fragment`
into a Markdown file must name one of its headings (GitHub slug rules) or an
explicit `id`/`name` anchor. External URLs are not fetched: this check is
deterministic and needs no network. Vendored trees are skipped.

    python3 .github/scripts/check-md-links.py            # every tracked .md
    python3 .github/scripts/check-md-links.py docs/a.md  # only these files
"""

from __future__ import annotations

import argparse
import bisect
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[2]

# Third-party trees keep their upstream documentation as is.
SKIPPED_PREFIXES = (
    "Services/zlib/", "Services/SQLite/", "Services/Bzlib/", "Services/UnRAR/",
    "Services/MiniUPnP/", "Services/GeoIP/", "Services/LibUTP/",
    "Plugins/RatDVDPlugin/", "Plugins/SWFPlugin/", "vcpkg_installed/",
)

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
# A closing fence carries no info string (CommonMark).
CLOSE_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")
BACKTICKS_RE = re.compile(r"`+")
# [text](target "title") and ![alt](target); text may hold one nested [..].
# The destination is read by inline_links(), which balances parentheses.
LINK_OPEN_RE = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(")
TITLE_OPEN_RE = re.compile(r"[ \t]+[\"'(]")
CLOSE_RE = re.compile(r"[ \t]*\)")
# CommonMark limits nesting too; the cap keeps every scan short.
MAX_PAREN_DEPTH = 32
REF_DEF_RE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
HREF_RE = re.compile(r"""<(?:a|img)\b[^>]*?\b(?:href|src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
HEADING_RE = re.compile(r"^ {0,3}#{1,6}(?=[ \t]|$)")
SETEXT_RE = re.compile(r"^ {0,3}(=+|-+)\s*$")
ANCHOR_RE = re.compile(r"""<[a-z]+\b[^>]*?\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)


def tracked_files(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True,
        capture_output=True).stdout
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def is_skipped(rel: str) -> bool:
    return rel.startswith(SKIPPED_PREFIXES) or "/node_modules/" in rel


def read_text(path: Path) -> str:
    data = path.read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def prose_lines(text: str):
    """Yield (line number, line) for lines outside fenced code blocks."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        if fence:
            close = CLOSE_FENCE_RE.match(line)
            if close and close.group(1)[0] == fence[0] and len(close.group(1)) >= len(fence):
                fence = None
            continue
        match = FENCE_RE.match(line)
        if match:
            fence = match.group(1)
            continue
        yield number, line


def strip_code_spans(line: str) -> str:
    """Drop inline code spans: a run of N backticks up to the next run of exactly N."""
    runs = [(m.start(), m.end()) for m in BACKTICKS_RE.finditer(line)]
    by_width: dict[int, list[int]] = {}
    for index, (start, end) in enumerate(runs):
        by_width.setdefault(end - start, []).append(index)
    out, pos, i = [], 0, 0
    while i < len(runs):
        start, end = runs[i]
        same = by_width[end - start]
        later = bisect.bisect_right(same, i)
        if later == len(same):
            i += 1
            continue
        close = same[later]
        out.append(line[pos:start])
        pos = runs[close][1]
        i = close + 1
    out.append(line[pos:])
    return "".join(out)


def heading_text(line: str) -> str | None:
    """Text of an ATX heading line (closing #s removed), or None."""
    match = HEADING_RE.match(line)
    if not match:
        return None
    text = line[match.end():].strip()
    closed = text.rstrip("#")
    if closed != text and (not closed or closed[-1] in " \t"):
        text = closed.rstrip()
    return text


def strip_markup(text: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)  # links keep their text
    text = re.sub(r"<[^>]+>", "", text)  # inline HTML
    return text.replace("`", "")


def slugify(text: str) -> str:
    """GitHub heading slug: lower case, drop punctuation, spaces to hyphens."""
    text = strip_markup(text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def anchors(text: str) -> set[str]:
    found: set[str] = set()
    seen: dict[str, int] = {}
    previous = ""
    for _, line in prose_lines(text):
        for anchor in ANCHOR_RE.findall(line):
            found.add(anchor)
        heading = heading_text(line)
        if (heading is None and SETEXT_RE.match(line) and previous.strip()
                and not previous.lstrip().startswith(("-", "*", "|"))):
            heading = previous
        previous = line
        if heading is None:
            continue
        slug = slugify(heading)
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return found


TITLE_CLOSERS = {'"': '"', "'": "'", "(": ")"}


def unescaped_positions(line: str, chars: str) -> dict[str, list[int]]:
    """Positions of each of `chars` in `line` that no backslash escapes."""
    found: dict[str, list[int]] = {char: [] for char in chars}
    backslashes = 0
    for index, char in enumerate(line):
        if char in found and backslashes % 2 == 0:
            found[char].append(index)
        backslashes = backslashes + 1 if char == "\\" else 0
    return found


def next_position(positions: list[int], index: int) -> int:
    k = bisect.bisect_left(positions, index)
    return positions[k] if k < len(positions) else -1


def destination_end(line: str, start: int, marks: dict[str, list[int]]) -> int:
    """End of the link destination that starts at `start`, or -1 if there is none."""
    if start < len(line) and line[start] == "<":
        close = next_position(marks[">"], start)
        return close + 1 if close >= 0 else -1
    i, depth = start, 0
    while i < len(line) and depth <= MAX_PAREN_DEPTH:
        char = line[i]
        if char == "\\":
            i += 2
            continue
        if char in " \t" or (char == ")" and depth == 0):
            break
        depth += char == "("
        depth -= char == ")"
        i += 1
    return -1 if depth or i == start else min(i, len(line))


def inline_links(line: str):
    """Yield inline link destinations; parentheses may nest (CommonMark).

    A destination stops at whitespace, an unbalanced ")" or MAX_PAREN_DEPTH open
    parentheses; an optional title follows. The search for the next link resumes
    after the closing ")", so link-like text inside a destination or title is not
    read as a link. Unescaped ">", quotes and ")" are located once per line, so
    hostile lines stay linear.
    """
    pos, marks = 0, None
    while (match := LINK_OPEN_RE.search(line, pos)) is not None:
        pos = match.end()
        if marks is None:
            marks = unescaped_positions(line, ">\"')")
        start = pos
        while start < len(line) and line[start] in " \t":
            start += 1
        end = destination_end(line, start, marks)
        if end < 0:
            continue
        close = CLOSE_RE.match(line, end)
        title = None if close else TITLE_OPEN_RE.match(line, end)
        if title:
            closer = next_position(marks[TITLE_CLOSERS[line[title.end() - 1]]], title.end())
            close = CLOSE_RE.match(line, closer + 1) if closer >= 0 else None
        if close:
            yield line[start:end]
            pos = close.end()


def link_targets(text: str):
    for number, line in prose_lines(text):
        line = strip_code_spans(line)
        for target in inline_links(line):
            yield number, target
        match = REF_DEF_RE.match(line)
        if match:
            yield number, match.group(1)
        for target in HREF_RE.findall(line):
            yield number, target


def check_file(root: Path, rel: str, tracked: set[str], dirs: set[str],
        cache: dict[str, set[str]]) -> list[str]:
    errors = []
    text = read_text(root / rel)
    base = PurePosixPath(rel).parent  # git and Markdown separate with '/'
    for number, target in link_targets(text):
        target = target.strip("<>").strip()
        if not target or SCHEME_RE.match(target) or target.startswith("//"):
            continue
        if "{{" in target or "$" in target:
            continue  # template placeholders
        path_part, _, fragment = target.partition("#")
        path_part = unquote(path_part.split("?", 1)[0])
        if path_part:
            if path_part.startswith("/"):
                resolved = PurePosixPath(path_part.lstrip("/"))
            else:
                resolved = base / path_part
            parts: list[str] = []
            escaped = False
            for part in resolved.parts:
                if part == "..":
                    if not parts:
                        escaped = True
                        break
                    parts.pop()
                elif part != ".":
                    parts.append(part)
            if escaped:
                errors.append(f"{rel}:{number}: link '{target}' leaves the repository")
                continue
            resolved_rel = "/".join(parts)
            if resolved_rel not in tracked and resolved_rel not in dirs and resolved_rel != "":
                errors.append(f"{rel}:{number}: link '{target}' names a path that is not tracked")
                continue
        else:
            resolved_rel = rel
        if not fragment or not resolved_rel.lower().endswith(".md"):
            continue
        if resolved_rel not in cache:
            cache[resolved_rel] = anchors(read_text(root / resolved_rel))
        if unquote(fragment) not in cache[resolved_rel] and fragment not in cache[resolved_rel]:
            errors.append(f"{rel}:{number}: link '{target}' names no heading or anchor in {resolved_rel}")
    return errors


def run(root: Path, only: list[str] | None = None) -> list[str]:
    tracked = set(tracked_files(root))
    dirs = {str(parent) for path in tracked for parent in PurePosixPath(path).parents if str(parent) != "."}
    markdown = sorted(p for p in tracked if p.lower().endswith(".md") and not is_skipped(p))
    if only is not None:
        wanted = {Path(p).as_posix().removeprefix("./") for p in only}
        markdown = [p for p in markdown if p in wanted]
    cache: dict[str, set[str]] = {}
    errors: list[str] = []
    for rel in markdown:
        if (root / rel).is_file():
            errors.extend(check_file(root, rel, tracked, dirs, cache))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="*", help="Markdown files to check (default: all tracked)")
    args = parser.parse_args()
    errors = run(REPO_ROOT, args.files or None)
    for error in errors:
        print(f"::error::{error}" if "GITHUB_ACTIONS" in os.environ else error)
    if errors:
        print(f"{len(errors)} broken Markdown link(s). Fix the target or the heading.", file=sys.stderr)
        return 1
    print("Markdown links OK.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
