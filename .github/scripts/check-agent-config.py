#!/usr/bin/env python3
"""Consistency checks for AI-agent instruction files.

Keeps AGENTS.md the single, compact source of truth, the skills and
file-scoped rules small and loadable, the generated tool copies in sync, the
Claude Code hooks wired, and the documented required checks equal to the
committed ruleset. Offline by default; pipe
`gh api repos/<o>/<r>/rulesets/<id>` into `--live-ruleset -` to also compare
the documented required checks with the live ruleset. `--write` regenerates
the derived files (.claude/rules, .github/instructions, .claude/skills stubs).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Codex stops reading project docs at 32 KiB and Claude Code recommends
# instruction files under 200 lines; keep a wide margin so the core rules are
# never truncated and stay cheap to load in every session.
AGENTS_MAX_BYTES = 12 * 1024
AGENTS_MAX_LINES = 180
CLAUDE_MAX_LINES = 30
# Short instruction files are followed more reliably; every file competes for
# the reviewer's attention.
COPILOT_MAX_CHARS = 4000
# Agent Skills guidance: keep SKILL.md well under 500 lines.
SKILL_MAX_LINES = 200
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SKILL_DESCRIPTION_MAX = 1024

SKILLS_DIR = ".agents/skills"
RETIRED_SKILL_DIRS = (".github/skills", ".cursor/skills", ".codex/skills")
# Claude Code discovers project skills only in `.claude/skills/`; that
# directory holds generated pointer stubs at the canonical skills.
CLAUDE_STUB_DIR = ".claude/skills"
CURSOR_RULES_DIR = ".cursor/rules"
CLAUDE_RULES_DIR = ".claude/rules"
COPILOT_INSTRUCTIONS_DIR = ".github/instructions"
CLAUDE_SETTINGS = ".claude/settings.json"
CODEX_HOOKS = ".codex/hooks.json"
# Every agent runs the same two hook scripts: (event, script) pairs.
# Every way an agent could merge or attest a runtime test asks the operator
# first (AGENTS.md, Ask first); merge-train.py calls the merge API itself.
MERGE_ASK_RULES = ("gh pr merge *", "gh api *pulls/*/merge*",
                   "*merge-train.py run*--execute*", "*merge-train.py attest*")
REQUIRED_HOOKS = (("PreToolUse", "agent-guard.py"), ("PostToolUse", "agent-edit-check.py"))
# Tools that read AGENTS.md natively need no adapter; these stay removed.
RETIRED_PATHS = (".cursorrules", ".clinerules", ".windsurfrules", ".aider.conf.yml", ".continue")
VENDORED_TREES = (
    "Services/zlib",
    "Services/SQLite",
    "Services/Bzlib",
    "Services/UnRAR",
    "Services/MiniUPnP",
    "Services/GeoIP",
    "Services/LibUTP",
    "Plugins/RatDVDPlugin",
    "Plugins/SWFPlugin",
)
READ_ONLY_PREFIXES = (
    "Services/",
    "Plugins/RatDVDPlugin/",
    "Plugins/SWFPlugin/",
    "Plugins/PluginWizard/",
)
SKIP_DIRS = {".git", "vcpkg", "vcpkg_installed", "node_modules", "Builds", ".vs"}

# Live GitHub values copied into instruction files drift silently; agents read
# them from the API instead.
LIVE_VALUE_PATTERNS = (
    re.compile(r"\bverified\s+(?:on\s+)?\d{4}-\d{2}-\d{2}", re.I),
    re.compile(r"\*\*\d+\*\*\s*(?:live|approv)", re.I),
    re.compile(r"\brequires?\s+\**\d+\**\s+(?:non-author\s+)?approv", re.I),
)

PATH_TOKEN_RE = re.compile(r"`([^`\s]+)`")
PATH_SUFFIXES = (".md", ".mdc", ".py", ".sh", ".yml", ".yaml", ".json", ".ps1", ".sln")
GENERATED_NOTE = "<!-- Generated from {source} by .github/scripts/check-agent-config.py --write; edit the source. -->"


def read(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8")


def repo_files(root: Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for name in filenames:
            out.append(name if rel_dir == "." else f"{rel_dir}/{name}")
    return out


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    i, parts = 0, []
    while i < len(pattern):
        if pattern.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(parts) + "$")


def split_frontmatter(text: str) -> tuple[dict[str, str], str] | None:
    """Line-based parser: Cursor writes unquoted globs YAML cannot load."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return None
    fields: dict[str, str] = {}
    for index, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            return fields, "".join(lines[index + 1:])
        key, sep, value = line.partition(":")
        if sep and not line.startswith((" ", "\t")):
            fields[key.strip()] = value.strip()
    return None


def frontmatter(text: str) -> dict[str, str] | None:
    parsed = split_frontmatter(text)
    return parsed[0] if parsed else None


def skill_files(root: Path) -> list[Path]:
    return sorted((root / SKILLS_DIR).glob("*/SKILL.md"))


def instruction_files(root: Path) -> list[str]:
    files = ["AGENTS.md", "CLAUDE.md", ".github/copilot-instructions.md"]
    files += sorted(p.relative_to(root).as_posix() for p in (root / SKILLS_DIR).rglob("*.md"))
    files += sorted(p.relative_to(root).as_posix() for p in (root / CURSOR_RULES_DIR).glob("*.mdc"))
    return [f for f in files if (root / f).is_file()]


# --- derived files --------------------------------------------------------


def rule_globs(meta: dict[str, str]) -> list[str]:
    return [g.strip() for g in meta.get("globs", "").split(",") if g.strip()]


def expected_derived(root: Path) -> dict[str, str]:
    """Map each generated file to the content its source implies."""
    out: dict[str, str] = {}
    for rule in sorted((root / CURSOR_RULES_DIR).glob("*.mdc")):
        parsed = split_frontmatter(rule.read_text(encoding="utf-8"))
        if parsed is None or not rule_globs(parsed[0]):
            continue
        meta, body = parsed
        globs = rule_globs(meta)
        source = rule.relative_to(root).as_posix()
        note = GENERATED_NOTE.format(source=f"`{source}`")
        body = body.lstrip("\n")
        paths = "".join(f'  - "{g}"\n' for g in globs)
        out[f"{CLAUDE_RULES_DIR}/{rule.stem}.md"] = f"---\npaths:\n{paths}---\n\n{note}\n\n{body}"
        out[f"{COPILOT_INSTRUCTIONS_DIR}/{rule.stem}.instructions.md"] = (
            f'---\napplyTo: "{",".join(globs)}"\n---\n\n{note}\n\n{body}'
        )
    for skill in skill_files(root):
        meta = frontmatter(skill.read_text(encoding="utf-8"))
        if meta is None:
            continue
        name = skill.parent.name
        canonical = f"{SKILLS_DIR}/{name}/SKILL.md"
        out[f"{CLAUDE_STUB_DIR}/{name}/SKILL.md"] = (
            f"---\nname: {name}\ndescription: {meta.get('description', '')}\n---\n\n"
            f"{GENERATED_NOTE.format(source=f'`{canonical}`')}\n\n"
            "Claude Code discovers project skills only in `.claude/skills/`.\n"
            f"Read the canonical skill at `{canonical}` and follow it in full.\n"
        )
    return out


def existing_derived(root: Path) -> set[str]:
    found = {p.relative_to(root).as_posix() for p in (root / CLAUDE_RULES_DIR).glob("*.md")}
    found |= {p.relative_to(root).as_posix() for p in (root / COPILOT_INSTRUCTIONS_DIR).glob("*.instructions.md")}
    found |= {p.relative_to(root).as_posix() for p in (root / CLAUDE_STUB_DIR).glob("*/SKILL.md")}
    return found


def write_derived(root: Path) -> list[str]:
    expected = expected_derived(root)
    changed = []
    for rel, content in expected.items():
        path = root / rel
        if not path.is_file() or path.read_text(encoding="utf-8") != content:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8", newline="\n")
            changed.append(rel)
    for rel in sorted(existing_derived(root) - set(expected)):
        (root / rel).unlink()
        changed.append(rel)
        parent = (root / rel).parent
        if parent != root and not any(parent.iterdir()):
            parent.rmdir()
    return changed


def check_derived(root: Path) -> list[str]:
    errors = []
    expected = expected_derived(root)
    for rel, content in sorted(expected.items()):
        path = root / rel
        if not path.is_file():
            errors.append(f"{rel} is missing; run check-agent-config.py --write")
        elif path.read_text(encoding="utf-8") != content:
            errors.append(f"{rel} is out of date with its source; run check-agent-config.py --write")
    for rel in sorted(existing_derived(root) - set(expected)):
        errors.append(f"{rel} has no source; run check-agent-config.py --write")
    for child in sorted((root / CLAUDE_STUB_DIR).glob("*")):
        if child.is_dir() and not (child / "SKILL.md").is_file():
            errors.append(f"{child.relative_to(root).as_posix()}: stub directory without SKILL.md")
    return errors


# --- checks ---------------------------------------------------------------


def check_sizes(root: Path) -> list[str]:
    errors = []
    agents = (root / "AGENTS.md").read_bytes()
    if len(agents) > AGENTS_MAX_BYTES:
        errors.append(f"AGENTS.md is {len(agents)} bytes (limit {AGENTS_MAX_BYTES}); move procedures to skills")
    if agents.count(b"\n") > AGENTS_MAX_LINES:
        errors.append(f"AGENTS.md has more than {AGENTS_MAX_LINES} lines")
    claude = read(root, "CLAUDE.md")
    first = next((line.strip() for line in claude.splitlines() if line.strip()), "")
    if first != "@AGENTS.md":
        errors.append("CLAUDE.md must start with '@AGENTS.md' so Claude Code loads the canonical rules")
    if len(claude.splitlines()) > CLAUDE_MAX_LINES:
        errors.append(f"CLAUDE.md exceeds {CLAUDE_MAX_LINES} lines; keep it a thin adapter")
    copilot = read(root, ".github/copilot-instructions.md")
    if len(copilot) > COPILOT_MAX_CHARS:
        errors.append(f".github/copilot-instructions.md is {len(copilot)} chars; keep it under {COPILOT_MAX_CHARS}")
    for rel in RETIRED_PATHS:
        if (root / rel).exists():
            errors.append(f"{rel} is a retired adapter; tools read AGENTS.md directly")
    return errors


def check_skills(root: Path) -> list[str]:
    errors = []
    for rel in RETIRED_SKILL_DIRS:
        if (root / rel).is_dir() and any((root / rel).glob("*/SKILL.md")):
            errors.append(f"skills must live only in {SKILLS_DIR}/ (found {rel}/)")
    names = set()
    for skill in skill_files(root):
        rel = skill.relative_to(root).as_posix()
        text = skill.read_text(encoding="utf-8")
        meta = frontmatter(text)
        if meta is None:
            errors.append(f"{rel}: missing or unterminated YAML frontmatter")
            continue
        name, description = meta.get("name", ""), meta.get("description", "")
        if name != skill.parent.name or not SKILL_NAME_RE.match(name):
            errors.append(f"{rel}: name '{name}' must equal the directory name in kebab-case")
        if not description or len(description) > SKILL_DESCRIPTION_MAX:
            errors.append(f"{rel}: description must be 1..{SKILL_DESCRIPTION_MAX} characters")
        elif "Use " not in description:
            errors.append(f"{rel}: description must say when to use the skill ('Use when ...')")
        if len(text.splitlines()) > SKILL_MAX_LINES:
            errors.append(f"{rel}: more than {SKILL_MAX_LINES} lines; move detail to references/")
        names.add(name)
    listed = set(re.findall(r"^\|\s*`([a-z0-9-]+)`\s*\|", read(root, "AGENTS.md"), re.M))
    for missing in sorted(names - listed):
        errors.append(f"skill '{missing}' is not listed in the AGENTS.md skills table")
    for stale in sorted(listed - names):
        errors.append(f"AGENTS.md lists skill '{stale}' but {SKILLS_DIR}/{stale}/SKILL.md is missing")
    return errors


def check_cursor_rules(root: Path, files: list[str]) -> list[str]:
    errors = []
    for rule in sorted((root / CURSOR_RULES_DIR).glob("*.mdc")):
        rel = rule.relative_to(root).as_posix()
        meta = frontmatter(rule.read_text(encoding="utf-8"))
        if meta is None:
            errors.append(f"{rel}: missing or unterminated frontmatter")
            continue
        if meta.get("alwaysApply", "").lower() != "false":
            errors.append(f"{rel}: alwaysApply must be false (global rules belong in AGENTS.md)")
        if meta.get("description", ""):
            errors.append(f"{rel}: leave description empty so the rule attaches by glob only")
        globs = meta.get("globs", "")
        if not globs or globs[0] in "[\"'":
            errors.append(f"{rel}: globs must be a non-empty, unquoted, comma-separated list")
            continue
        for pattern in rule_globs(meta):
            regex = glob_to_regex(pattern)
            if not any(regex.match(f) for f in files):
                errors.append(f"{rel}: glob '{pattern}' matches no file")
            literal = pattern.lstrip("*/")
            if any(literal.startswith(p) or f"/{p}" in pattern for p in READ_ONLY_PREFIXES):
                errors.append(f"{rel}: glob '{pattern}' targets a read-only third-party tree")
    return errors


def check_paths(root: Path, docs: list[str]) -> list[str]:
    errors = []
    for rel in docs:
        for token in PATH_TOKEN_RE.findall(read(root, rel)):
            token = token.rstrip(".,;:)")
            if any(c in token for c in "*{}<>$") or token.startswith(("-", "@", "http")):
                continue
            # Only multi-segment paths: bare names and `prefix/` tokens are
            # usually branch prefixes or generic file names.
            if "/" not in token.rstrip("/"):
                continue
            if token.endswith("/") or token.endswith(PATH_SUFFIXES):
                if not (root / token).exists():
                    errors.append(f"{rel}: referenced path '{token}' does not exist")
    return errors


def check_live_values(root: Path, docs: list[str]) -> list[str]:
    errors = []
    for rel in docs:
        for number, line in enumerate(read(root, rel).splitlines(), start=1):
            if any(p.search(line) for p in LIVE_VALUE_PATTERNS):
                errors.append(f"{rel}:{number}: hard-coded live value or verification date; point to the API instead")
    return errors


def check_duplication(root: Path, docs: list[str]) -> list[str]:
    def long_lines(text: str) -> set[str]:
        return {" ".join(l.split()) for l in text.splitlines() if len(l.strip()) >= 60}

    core = long_lines(read(root, "AGENTS.md"))
    errors = []
    for rel in docs:
        if rel == "AGENTS.md":
            continue
        shared = core & long_lines(read(root, rel))
        if len(shared) > 3:
            errors.append(f"{rel}: copies {len(shared)} lines of AGENTS.md; link to it instead")
    return errors


def hook_targets(rel: str, hooks: dict, root: Path) -> tuple[set[tuple[str, str]], list[str]]:
    """Return the (event, script) pairs a hooks object runs, and missing scripts."""
    found: set[tuple[str, str]] = set()
    errors = []
    for event, groups in hooks.items():
        for group in groups if isinstance(groups, list) else []:
            for hook in group.get("hooks", []):
                command = hook.get("command", "")
                for script in re.findall(r"\$CLAUDE_PROJECT_DIR/([^\"'\s]+)", command):
                    if not (root / script).is_file():
                        errors.append(f"{rel}: {event} hook script {script} does not exist")
                for script in re.findall(r"agent-hook\.sh\"?\s+([\w.-]+\.py)", command):
                    found.add((event, script))
                    if not (root / ".github/scripts" / script).is_file():
                        errors.append(f"{rel}: {event} hook target {script} does not exist")
    for event, script in REQUIRED_HOOKS:
        if (event, script) not in found:
            errors.append(f"{rel}: {event} must run {script} through agent-hook.sh")
    return found, errors


def check_codex_hooks(root: Path) -> list[str]:
    path = root / CODEX_HOOKS
    if not path.is_file():
        return [f"{CODEX_HOOKS} is missing"]
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{CODEX_HOOKS}: invalid JSON ({exc})"]
    return hook_targets(CODEX_HOOKS, config.get("hooks", {}), root)[1]


def check_claude_settings(root: Path) -> list[str]:
    path = root / CLAUDE_SETTINGS
    if not path.is_file():
        return [f"{CLAUDE_SETTINGS} is missing"]
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{CLAUDE_SETTINGS}: invalid JSON ({exc})"]
    errors = []
    if settings.get("attribution") != {"commit": "", "pr": ""}:
        errors.append(f'{CLAUDE_SETTINGS}: set "attribution": {{"commit": "", "pr": ""}} (no AI trailers or PR footers)')
    deny = settings.get("permissions", {}).get("deny", [])
    for tree in VENDORED_TREES:
        if f"Edit(/{tree}/**)" not in deny:
            errors.append(f"{CLAUDE_SETTINGS}: deny Edit(/{tree}/**) (vendored tree)")
    for rule in deny:
        if rule.startswith("Bash(") and "PowerShell(" + rule[len("Bash("):] not in deny:
            errors.append(f"{CLAUDE_SETTINGS}: mirror {rule} as a PowerShell(...) deny")
    ask = settings.get("permissions", {}).get("ask", [])
    for rule in MERGE_ASK_RULES:
        for shell in ("Bash", "PowerShell"):
            if f"{shell}({rule})" not in ask:
                errors.append(f"{CLAUDE_SETTINGS}: ask before {shell}({rule}) (only the maintainer merges)")
    errors += hook_targets(CLAUDE_SETTINGS, settings.get("hooks", {}), root)[1]
    return errors


def documented_checks(agents: str) -> set[str]:
    match = re.search(r"required checks: (.*?); plus", agents)
    return {name.strip() for name in match.group(1).split(",")} if match else set()


def check_ruleset(root: Path, live: dict | None) -> list[str]:
    errors = []
    agents = " ".join(read(root, "AGENTS.md").split())
    listed = documented_checks(agents)
    if not listed:
        errors.append("AGENTS.md must list the required checks ('required checks: ...; plus')")
    desired = json.loads(read(root, ".github/rulesets/protect-develop.desired.json"))
    for source, ruleset in (("committed", desired), ("live", live)):
        if ruleset is None:
            continue
        rules = {r["type"]: r.get("parameters", {}) for r in ruleset.get("rules", [])}
        enforced = {c["context"] for c in
                    rules.get("required_status_checks", {}).get("required_status_checks", [])}
        for name in sorted(enforced - listed):
            errors.append(f"AGENTS.md does not list {source} required check '{name}'")
        for name in sorted(listed - enforced):
            errors.append(f"AGENTS.md lists '{name}' but the {source} ruleset does not require it")
        review = rules.get("copilot_code_review", {})
        if review.get("review_on_push") or review.get("review_draft_pull_requests"):
            errors.append(f"{source} ruleset enables automatic Copilot review; AGENTS.md says reviews are on request")
    return errors


def run(root: Path, live: dict | None = None) -> list[str]:
    docs = instruction_files(root)
    errors = []
    errors += check_sizes(root)
    errors += check_skills(root)
    errors += check_cursor_rules(root, repo_files(root))
    errors += check_derived(root)
    errors += check_paths(root, docs)
    errors += check_live_values(root, docs)
    errors += check_duplication(root, docs)
    errors += check_claude_settings(root)
    errors += check_codex_hooks(root)
    errors += check_ruleset(root, live)
    return errors


def load_live_ruleset(source: str | None) -> dict | None:
    """Read the live ruleset from stdin ('-') or a JSON file inside the repository."""
    if source is None:
        return None
    if source == "-":
        return json.load(sys.stdin)
    path = (REPO_ROOT / source).resolve()
    if not path.is_relative_to(REPO_ROOT):
        raise SystemExit(f"--live-ruleset must be '-' or a path inside the repository: {source}")
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live-ruleset", metavar="JSON", help="'-' for stdin, or a repo-relative file")
    parser.add_argument("--write", action="store_true", help="regenerate derived rule and stub files first")
    args = parser.parse_args()
    if args.write:
        for rel in write_derived(REPO_ROOT):
            print(f"updated {rel}")
    errors = run(REPO_ROOT, load_live_ruleset(args.live_ruleset))
    for error in errors:
        print(f"::error::{error}")
    if not errors:
        print(f"Agent configuration OK ({len(instruction_files(REPO_ROOT))} instruction files).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
