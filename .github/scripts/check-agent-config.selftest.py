#!/usr/bin/env python3
"""Regression tests for check-agent-config.py (offline, no network)."""

from __future__ import annotations

import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("check_agent_config", HERE / "check-agent-config.py")
cac = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cac)

COPIED = [
    "AGENTS.md",
    "CLAUDE.md",
    ".github/copilot-instructions.md",
    ".github/instructions",
    ".github/rulesets/protect-develop.desired.json",
    ".github/scripts/agent-hook.sh",
    ".github/scripts/agent-guard.py",
    ".github/scripts/agent-edit-check.py",
    ".agents",
    ".claude",
    ".codex",
    ".cursor/rules",
]


class RepoState(unittest.TestCase):
    def test_repository_passes(self):
        self.assertEqual(cac.run(cac.REPO_ROOT), [])

    def skill_text(self, name):
        return (cac.REPO_ROOT / ".agents/skills" / name / "SKILL.md").read_text(encoding="utf-8")

    def test_finish_verdict_phrases(self):
        text = self.skill_text("envy-pr-workflow")
        self.assertIn("Technically ready for human validation", text)
        self.assertIn("Blocked: <precise reason>", text)

    def test_skills_keep_no_blocked_or_unsafe_advice(self):
        for path in (cac.REPO_ROOT / ".agents/skills").rglob("*.md"):
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"`gh pr checks\s+\S[^`]*`", path)
            self.assertNotIn("force-with-lease", text, path)
            self.assertNotRegex(text, r"gh pr merge[^\n`]*--(?:admin|auto)", path)

    def test_review_skill_uses_ccr_route(self):
        self.assertIn("/ccr/review_threads", self.skill_text("envy-review-requests"))

    def test_hooks_cover_shell_and_edits(self):
        settings = json.loads((cac.REPO_ROOT / ".claude/settings.json").read_text(encoding="utf-8"))
        hooks = json.dumps(settings["hooks"])
        self.assertIn("agent-guard.py", hooks)
        self.assertIn("agent-edit-check.py", hooks)

    def test_live_ruleset_path_must_stay_in_repository(self):
        for source in ("../outside.json", "/etc/passwd"):
            with self.assertRaises(SystemExit):
                cac.load_live_ruleset(source)


class Mutations(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        for rel in COPIED:
            src, dst = cac.REPO_ROOT / rel, self.tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)
        # Each mutation test asserts its own error; the fixture tree lacks the
        # product files, so unrelated glob/path errors are expected here.

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def errors(self, live=None):
        return "\n".join(cac.run(self.tmp, live))

    def edit(self, rel, old, new):
        path = self.tmp / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture drift in {rel}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def append(self, rel, text):
        with (self.tmp / rel).open("a", encoding="utf-8") as fh:
            fh.write(text)

    def settings(self):
        return json.loads((self.tmp / ".claude/settings.json").read_text(encoding="utf-8"))

    def save_settings(self, settings):
        (self.tmp / ".claude/settings.json").write_text(json.dumps(settings), encoding="utf-8")

    def desired(self):
        return json.loads((self.tmp / ".github/rulesets/protect-develop.desired.json").read_text(encoding="utf-8"))

    # --- sizes and adapters -------------------------------------------------

    def test_agents_size_budget(self):
        self.append("AGENTS.md", "filler line\n" * 2000)
        self.assertIn("AGENTS.md is", self.errors())

    def test_agents_line_budget(self):
        self.append("AGENTS.md", "x\n" * (cac.AGENTS_MAX_LINES + 1))
        self.assertIn("AGENTS.md has more than", self.errors())

    def test_claude_must_import_agents(self):
        self.edit("CLAUDE.md", "@AGENTS.md", "Read AGENTS.md")
        self.assertIn("must start with '@AGENTS.md'", self.errors())

    def test_claude_must_stay_thin(self):
        self.append("CLAUDE.md", "x\n" * cac.CLAUDE_MAX_LINES)
        self.assertIn("keep it a thin adapter", self.errors())

    def test_copilot_review_budget(self):
        self.append(".github/copilot-instructions.md", "x" * cac.COPILOT_MAX_CHARS)
        self.assertIn(f"keep it under {cac.COPILOT_MAX_CHARS}", self.errors())

    def test_retired_adapters(self):
        for rel in (".cursorrules", ".clinerules", ".windsurfrules", ".aider.conf.yml"):
            (self.tmp / rel).write_text("Read AGENTS.md\n", encoding="utf-8")
        (self.tmp / ".continue/rules").mkdir(parents=True)
        errors = self.errors()
        for rel in cac.RETIRED_PATHS:
            self.assertIn(f"{rel} is a retired adapter", errors)

    # --- skills -------------------------------------------------------------

    def test_skill_name_must_match_directory(self):
        self.edit(".agents/skills/envy-pr-workflow/SKILL.md", "name: envy-pr-workflow", "name: pr")
        self.assertIn("must equal the directory name", self.errors())

    def test_skill_description_must_say_when(self):
        self.edit(".agents/skills/envy-debugging/SKILL.md", " Use when", " Apply when")
        self.assertIn("must say when to use the skill", self.errors())

    def test_skill_line_budget(self):
        self.append(".agents/skills/envy-code-review/SKILL.md", "x\n" * cac.SKILL_MAX_LINES)
        self.assertIn("move detail to references/", self.errors())

    def test_unlisted_skill(self):
        skill = self.tmp / ".agents/skills/envy-extra/SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text("---\nname: envy-extra\ndescription: Extra. Use when testing.\n---\n", encoding="utf-8")
        self.assertIn("'envy-extra' is not listed", self.errors())

    def test_listed_skill_must_exist(self):
        shutil.rmtree(self.tmp / ".agents/skills/envy-debugging")
        self.assertIn("lists skill 'envy-debugging'", self.errors())

    def test_skill_outside_shared_directory(self):
        skill = self.tmp / ".github/skills/old/SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text("---\nname: old\ndescription: Old.\n---\n", encoding="utf-8")
        self.assertIn("skills must live only in .agents/skills/", self.errors())

    def test_unterminated_skill_frontmatter(self):
        path = self.tmp / ".agents/skills/envy-code-review/SKILL.md"
        text = path.read_text(encoding="utf-8").split("\n")
        closing = text.index("---", 1)
        path.write_text("\n".join(text[:closing] + text[closing + 1:]), encoding="utf-8")
        self.assertIn("missing or unterminated YAML frontmatter", self.errors())

    # --- path-scoped rules --------------------------------------------------

    def test_cursor_rule_always_apply(self):
        self.edit(".cursor/rules/01-cpp.mdc", "alwaysApply: false", "alwaysApply: true")
        self.assertIn("alwaysApply must be false", self.errors())

    def test_cursor_rule_quoted_array_globs(self):
        self.edit(".cursor/rules/07-documentation.mdc", "globs: docs/**", 'globs: ["docs/**"')
        self.assertIn("unquoted, comma-separated", self.errors())

    def test_cursor_rule_dead_glob(self):
        self.edit(".cursor/rules/01-cpp.mdc", "**/*.inl", "**/*.inl,**/*.cxx")
        self.assertIn("glob '**/*.cxx' matches no file", self.errors())

    def test_cursor_rule_read_only_tree(self):
        (self.tmp / "Services/zlib/zlib.h").parent.mkdir(parents=True)
        (self.tmp / "Services/zlib/zlib.h").write_text("x\n", encoding="utf-8")
        self.edit(".cursor/rules/06-p2p-protocols.mdc", "Remote/**", "Remote/**,**/Services/**")
        self.assertIn("read-only third-party tree", self.errors())

    # --- generated files ----------------------------------------------------

    def test_generated_rule_out_of_date(self):
        self.append(".cursor/rules/01-cpp.mdc", "\n- New rule.\n")
        errors = self.errors()
        self.assertIn(".claude/rules/01-cpp.md is out of date", errors)
        self.assertIn(".github/instructions/01-cpp.instructions.md is out of date", errors)

    def test_generated_rule_hand_edit(self):
        self.append(".github/instructions/07-documentation.instructions.md", "\nHand edit.\n")
        self.assertIn("07-documentation.instructions.md is out of date", self.errors())

    def test_missing_claude_stub(self):
        shutil.rmtree(self.tmp / ".claude/skills/envy-code-review")
        self.assertIn(".claude/skills/envy-code-review/SKILL.md is missing", self.errors())

    def test_orphan_generated_files(self):
        stub = self.tmp / ".claude/skills/envy-extra/SKILL.md"
        stub.parent.mkdir(parents=True)
        stub.write_text("---\nname: envy-extra\n---\n", encoding="utf-8")
        (self.tmp / ".claude/rules/99-old.md").write_text("x\n", encoding="utf-8")
        errors = self.errors()
        self.assertIn(".claude/skills/envy-extra/SKILL.md has no source", errors)
        self.assertIn(".claude/rules/99-old.md has no source", errors)

    def test_write_repairs_generated_files(self):
        self.append(".cursor/rules/01-cpp.mdc", "\n- New rule.\n")
        shutil.rmtree(self.tmp / ".claude/skills/envy-code-review")
        (self.tmp / ".claude/rules/99-old.md").write_text("x\n", encoding="utf-8")
        cac.write_derived(self.tmp)
        self.assertEqual(cac.check_derived(self.tmp), [])
        self.assertFalse((self.tmp / ".claude/rules/99-old.md").exists())
        self.assertIn("- New rule.", (self.tmp / ".claude/rules/01-cpp.md").read_text(encoding="utf-8"))

    # --- content ------------------------------------------------------------

    def test_dead_path_reference(self):
        self.append(".agents/skills/envy-code-review/SKILL.md", "\nSee `docs/10_dev/does-not-exist.md`.\n")
        self.assertIn("'docs/10_dev/does-not-exist.md' does not exist", self.errors())

    def test_hard_coded_live_value(self):
        self.append(".agents/skills/envy-code-review/SKILL.md", "\nThe ruleset requires 1 approval.\n")
        self.assertIn("hard-coded live value", self.errors())

    def test_duplicated_core_rules(self):
        core = (self.tmp / "AGENTS.md").read_text(encoding="utf-8")
        self.append(".agents/skills/envy-debugging/SKILL.md",
                    "\n".join(l for l in core.splitlines() if len(l.strip()) >= 60)[:3000])
        self.assertIn("copies", self.errors())

    # --- Claude Code settings -----------------------------------------------

    def test_attribution_must_be_empty(self):
        settings = self.settings()
        settings.pop("attribution")
        self.save_settings(settings)
        self.assertIn('set "attribution"', self.errors())

    def test_vendored_tree_edit_deny(self):
        settings = self.settings()
        settings["permissions"]["deny"].remove("Edit(/Services/zlib/**)")
        self.save_settings(settings)
        self.assertIn("deny Edit(/Services/zlib/**)", self.errors())

    def test_bash_deny_needs_powershell_mirror(self):
        settings = self.settings()
        settings["permissions"]["deny"].append("Bash(git rebase *)")
        self.save_settings(settings)
        self.assertIn("mirror Bash(git rebase *) as a PowerShell(...) deny", self.errors())

    def test_merge_paths_must_ask(self):
        settings = self.settings()
        settings["permissions"]["ask"].remove("Bash(*merge-train.py run*--execute*)")
        self.save_settings(settings)
        self.assertIn("ask before Bash(*merge-train.py run*--execute*)", self.errors())

    def test_hook_target_must_exist(self):
        (self.tmp / ".github/scripts/agent-guard.py").unlink()
        self.assertIn("hook target agent-guard.py does not exist", self.errors())

    def test_codex_hooks_run_the_same_scripts(self):
        path = self.tmp / ".codex/hooks.json"
        hooks = json.loads(path.read_text(encoding="utf-8"))
        del hooks["hooks"]["PostToolUse"]
        path.write_text(json.dumps(hooks), encoding="utf-8")
        self.assertIn(".codex/hooks.json: PostToolUse must run agent-edit-check.py", self.errors())

    def test_codex_hooks_missing(self):
        (self.tmp / ".codex/hooks.json").unlink()
        self.assertIn(".codex/hooks.json is missing", self.errors())

    def test_claude_hooks_must_stay_wired(self):
        settings = self.settings()
        settings["hooks"].pop("PreToolUse")
        self.save_settings(settings)
        self.assertIn(".claude/settings.json: PreToolUse must run agent-guard.py", self.errors())

    def test_invalid_settings_json(self):
        (self.tmp / ".claude/settings.json").write_text("{", encoding="utf-8")
        self.assertIn("invalid JSON", self.errors())

    # --- ruleset ------------------------------------------------------------

    def test_missing_required_check(self):
        self.edit("AGENTS.md", "SonarCloud Code Analysis", "Sonar")
        self.assertIn("required check 'SonarCloud Code Analysis'", self.errors())

    def test_documented_check_not_enforced(self):
        self.edit("AGENTS.md", "SonarCloud Code Analysis,", "SonarCloud Code Analysis, Docs Check,")
        self.assertIn("lists 'Docs Check' but the committed ruleset does not require it", self.errors())

    def test_live_ruleset_drops_a_check(self):
        live = self.desired()
        for rule in live["rules"]:
            if rule["type"] == "required_status_checks":
                checks = rule["parameters"]["required_status_checks"]
                rule["parameters"]["required_status_checks"] = [
                    c for c in checks if c["context"] != "Format Check"]
        self.assertIn("lists 'Format Check' but the live ruleset does not require it", self.errors(live))

    def test_live_automatic_copilot_review(self):
        live = {"rules": [{"type": "copilot_code_review", "parameters": {"review_on_push": True}}]}
        self.assertIn("enables automatic Copilot review", self.errors(live))


if __name__ == "__main__":
    unittest.main(verbosity=1)
