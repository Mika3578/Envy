#!/usr/bin/env python3
"""Regression tests for agent-guard.py (offline; uses a throw-away git repo)."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("agent_guard", HERE / "agent-guard.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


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


class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.repo = cls.tmp.name
        subprocess.run(["git", "init", "-q", "-b", "fix/sample", cls.repo], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def blocked(self, command, cwd=None):
        try:
            guard.check_command(command, cwd or self.repo)
        except guard.Blocked:
            return True
        return False

    def assertBlocked(self, *commands):
        for command in commands:
            self.assertTrue(self.blocked(command), command)

    def assertAllowed(self, *commands):
        for command in commands:
            self.assertFalse(self.blocked(command), command)

    def test_force_push_variants(self):
        self.assertBlocked(
            "git push --force origin fix/sample",
            "git push -f origin fix/sample",
            "git push -uf origin fix/sample",
            "git push --force-with-lease=fix/sample origin fix/sample",
            "git push origin +fix/sample",
            "git push --mirror origin",
        )

    def test_protected_branches_and_upstream(self):
        self.assertBlocked(
            "git push origin develop",
            "git push origin HEAD:develop",
            "git push origin HEAD:refs/heads/main",
            "git push origin :legacy",
            "git push upstream fix/sample",
            "git push https://github.com/GetEnvy/Envy.git fix/sample",
            "git -C . push origin develop",
        )

    def test_hook_and_signing_bypass(self):
        self.assertBlocked(
            "git commit --no-verify -m 'fix: x'",
            "git commit -nm 'fix: x'",
            "git commit --no-gpg-sign -m x",
            "git -c commit.gpgsign=false commit -m x",
            "git config commit.gpgsign false",
            "git push --no-verify origin fix/sample",
            "git -c core.hooksPath=/dev/null commit -m x",
        )

    def test_ai_attribution_in_commit_messages(self):
        self.assertBlocked(
            "git commit -m 'fix: x' -m 'Co-authored-by: Claude <claude@example.com>'",
            "git commit --trailer 'Co-authored-by: Copilot <x@users.noreply.github.com>' -m x",
            "git commit -m 'docs: y\n\nGenerated with Claude Code'",
        )

    def test_merge_approval_and_settings(self):
        self.assertBlocked(
            "gh pr merge 12 --admin --squash",
            "gh pr merge 12 --auto --squash",
            "gh pr merge 12 --rebase",
            "gh pr review 12 --approve",
            "gh api -X PUT repos/o/r/rulesets/1 --input after.json",
            "gh api repos/o/r/rulesets -f name=x",
            "gh api -X DELETE repos/o/r/branches/develop/protection",
            "gh api -X PUT repos/o/r/pulls/12/merge -f merge_method=rebase",
            "gh api -X PUT repos/o/r/pulls/12/ccr/auto_merge -f merge_method=squash",
            "gh api repos/o/r/pulls/12/reviews -f event=APPROVE",
            "gh api -X PATCH repos/o/r -f allow_auto_merge=true",
            "gh repo edit --enable-auto-merge",
            "gh secret set TOKEN",
        )

    def test_compound_and_nested_commands(self):
        self.assertBlocked(
            "git add -A && git commit -m x && git push --force origin fix/sample",
            "cd sub; git push origin develop",
            "bash -c 'git push --force origin fix/sample'",
            "pwsh -Command \"git push origin develop\"",
            "GIT_TRACE=1 git push -f origin fix/sample",
            "git status\ngit push origin main",
        )

    def test_ordinary_work_is_allowed(self):
        self.assertAllowed(
            "git push -u origin fix/sample",
            "git push origin HEAD:fix/sample",
            "git push -n origin fix/sample",
            "git push -o ci.skip origin fix/sample",
            "git commit -m 'fix(kad): bound the bucket size'",
            "git commit -am 'docs: mention -n in the guide'",
            "git merge --no-edit origin/develop",
            "gh pr merge 12 --squash --subject 'fix: x' --body-file summary.md",
            "gh pr ready 12",
            "gh pr review 12 --comment -b 'LGTM?'",
            "gh api repos/o/r/rulesets/1",
            "gh api repos/o/r/rules/branches/develop",
            "gh api repos/o/r/pulls/12/comments/3/replies -f body='Fixed in abc'",
            "rg force-push docs/",
            "echo 'git push --force is forbidden'",
        )

    def test_here_document_data_is_not_a_command(self):
        self.assertAllowed(
            "cat > body.md <<'EOF'\n"
            "gh api -X PUT repos/o/r/rulesets/1 --input after.json\n"
            "git push --force origin develop\n"
            "EOF\n"
            "gh api -X PATCH repos/o/r/pulls/12 -F body=@body.md",
            "python3 - <<EOF\nprint('git push origin main')\nEOF",
            "cat <<-EOF > notes.txt\n\tgit push -f origin x\n\tEOF",
        )

    def test_here_document_read_by_a_shell_is_checked(self):
        self.assertBlocked(
            "bash <<'EOF'\ngit push --force origin fix/sample\nEOF",
            "sh -s <<EOF\ngh pr merge 12 --admin\nEOF",
            "cat > x <<A\ndata\nA\nbash <<'B'\ngit push origin develop\nB",
        )

    def test_here_document_commit_message_is_checked(self):
        self.assertBlocked(
            "git commit -F - <<'EOF'\nfix: x\n\nCo-authored-by: Claude <claude@example.com>\nEOF",
            "git commit --file=- <<EOF\nfix: x\n\nGenerated with a tool\nEOF",
        )
        self.assertAllowed("git commit -F - <<'EOF'\nfix(kad): bound the bucket size\n\nBody text.\nEOF")

    def test_quoted_or_unterminated_markers_hide_nothing(self):
        self.assertBlocked(
            "echo \"<<EOF\"\ngit push --force origin fix/sample\nEOF",
            "echo '<<EOF'\ngit push origin develop\nEOF",
            "cat <<EOF\ndata\ngit push --force origin fix/sample",
            "echo x <<<word\ngit push origin main",
        )

    def test_bare_push_on_a_protected_branch(self):
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-q", "-b", "develop", repo], check=True)
            self.assertTrue(self.blocked("git push", repo))
            self.assertTrue(self.blocked("git push origin HEAD", repo))
        self.assertAllowed("git push", "git push origin HEAD")

    def test_git_dash_c_reads_the_branch_of_that_directory(self):
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-q", "-b", "develop", repo], check=True)
            # The hook runs in the feature checkout; -C points at a develop checkout.
            # Quoted as bash needs it: a Windows path holds backslashes.
            self.assertTrue(self.blocked(f"git -C {shlex.quote(repo)} push origin HEAD"))
            self.assertTrue(self.blocked(f"git -C {shlex.quote(repo)} push"))
            # And the reverse: hook on develop, -C on the feature checkout.
            self.assertFalse(self.blocked(f"git -C {shlex.quote(str(self.repo))} push origin HEAD", repo))

    def test_powershell_reads_backslashes_literally(self):
        self.assertEqual(guard.tokens(r"git -C C:\src\Envy push", escapes=False)[2], r"C:\src\Envy")
        self.assertEqual(guard.tokens(r"git -C C:\src\Envy push")[2], "C:srcEnvy")
        with tempfile.TemporaryDirectory() as tmp:
            # A develop checkout at `dev\checkout` relative to the session directory:
            # nested folders on Windows, one folder name elsewhere. A relative path keeps
            # spaces or quotes in the temporary directory out of the command.
            subprocess.run(["git", "init", "-q", "-b", "develop", os.path.join(tmp, "dev\\checkout")], check=True)
            # PowerShell keeps the backslash, quoted or not.
            for command in ('git -C "dev\\checkout" push origin HEAD', "git -C dev\\checkout push origin HEAD"):
                powershell = self.run_main({"tool_name": "PowerShell", "tool_input": {"command": command}, "cwd": tmp})
                self.assertEqual(powershell.returncode, 2, (command, powershell.stderr))
            # bash removes an unquoted backslash, so git would not reach that checkout.
            bash = self.run_main({"tool_name": "Bash", "tool_input": {"command": "git -C dev\\checkout push origin HEAD"},
                                  "cwd": tmp})
            self.assertEqual(bash.returncode, 0, bash.stderr)

    def test_push_repo_option_names_the_remote(self):
        self.assertBlocked("git push --repo upstream", "git push --repo=upstream",
                           "git push --repo https://github.com/GetEnvy/Envy.git fix/sample")
        self.assertAllowed("git push --repo origin fix/sample")

    def run_main(self, payload):
        data = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.run(
            [sys.executable, str(HERE / "agent-guard.py")],
            input=data, capture_output=True, text=True, check=False,
        )

    def test_claude_code_and_codex_payloads(self):
        for payload in (
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git push --force origin x"}},
            {"hook_event_name": "PreToolUse", "tool_name": "Bash", "turn_id": "t1", "cwd": self.repo,
             "tool_input": {"command": ["git", "push", "-f", "origin", "x"]}},
        ):
            result = self.run_main(payload)
            self.assertEqual(result.returncode, 2, payload)
            self.assertIn("Envy agent guard", result.stderr)
            self.assertEqual(result.stdout, "", "Claude Code and Codex read the reason from stderr")
        ok = self.run_main({"hook_event_name": "PreToolUse", "tool_input": {"command": "git status"}})
        self.assertEqual((ok.returncode, ok.stdout), (0, ""))

    def test_cursor_payloads_always_get_a_permission_reply(self):
        for payload in (
            {"cursor_version": "2.0", "hook_event_name": "preToolUse", "tool_name": "Shell",
             "tool_input": {"command": "git push --force origin x", "working_directory": self.repo}},
            {"cursor_version": "2.0", "hook_event_name": "beforeShellExecution", "command": "git push -f origin x"},
        ):
            result = self.run_main(payload)
            self.assertEqual(result.returncode, 2, payload)
            self.assertEqual(json.loads(result.stdout)["permission"], "deny")
        ok = self.run_main({"cursor_version": "2.0", "tool_name": "Shell", "tool_input": {"command": "git status"}})
        self.assertEqual(ok.returncode, 0)
        self.assertEqual(json.loads(ok.stdout), {"permission": "allow"})
        other = self.run_main({"cursor_version": "2.0", "tool_name": "Read", "tool_input": {"file_path": "a.txt"}})
        self.assertEqual(json.loads(other.stdout), {"permission": "allow"})

    def test_malformed_payloads_are_allowed(self):
        for payload in ("not json", "[1, 2]", {"tool_input": "git push --force"}, {}):
            self.assertEqual(self.run_main(payload).returncode, 0, payload)



class LegacyLocale(unittest.TestCase):
    def test_branch_name_decodes_as_utf8_in_any_locale(self):
        # An undecodable branch name used to raise past the guard's except clause.
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", "-b", "caf\u00e9-\U0001f50d", tmp], check=True)
            code = ("import importlib.util, sys\n"
                    "spec = importlib.util.spec_from_file_location('guard', sys.argv[1])\n"
                    "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
                    "print(ascii(g.current_branch(sys.argv[2])))\n")
            out = run_in_legacy_locale(code, HERE / "agent-guard.py", tmp)
        self.assertEqual(out.strip(), "'caf\\xe9-\\U0001f50d'")


if __name__ == "__main__":
    unittest.main(verbosity=1)
