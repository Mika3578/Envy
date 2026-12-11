#!/usr/bin/env python3
"""Gate Cursor shell execution (beforeShellExecution).

Inspired by public Cursor hook packs (e.g. agent-engineering-handbook
guard_before_shell patterns: segment shell operators, deny catastrophic
deletes, gate protected-ref pushes). Tuned for Envy AGENTS.md hard stops:
deny force/direct push to develop|main|legacy, --no-verify/--no-gpg-sign,
and admin/ruleset bypass. Malformed input fails closed with deny.
"""

from __future__ import annotations

import json
import posixpath
import re
import shlex
import sys
from pathlib import Path

COMMAND_SEPARATORS = frozenset({";", "&&", "||", "|", "&"})
FORCE_FLAGS = frozenset({"--force", "--force-with-lease", "--force-if-includes"})
SKIP_FLAGS = frozenset({"--no-verify", "--no-gpg-sign"})
PROTECTED_REFS = frozenset({"develop", "main", "legacy"})
RULESET_BYPASS = re.compile(
	r"bypass[\s\S]{0,40}ruleset|ruleset[\s\S]{0,40}bypass|disable[_-]?branch[_-]?protection",
	re.IGNORECASE,
)


def deny(user_message: str, agent_message: str) -> None:
	print(
		json.dumps(
			{
				"permission": "deny",
				"user_message": user_message,
				"agent_message": agent_message,
			}
		)
	)


def allow() -> None:
	print(json.dumps({"permission": "allow"}))


def tokenize(command: str) -> list[str] | None:
	try:
		lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
		lexer.whitespace_split = True
		lexer.commenters = ""
		return list(lexer)
	except ValueError:
		return None


def segments(tokens: list[str]) -> list[list[str]]:
	out: list[list[str]] = []
	cur: list[str] = []
	for token in tokens:
		if token in COMMAND_SEPARATORS:
			if cur:
				out.append(cur)
				cur = []
			continue
		cur.append(token)
	if cur:
		out.append(cur)
	return out


def exe_name(token: str) -> str:
	return Path(token).name.lower()


def catastrophic_path(path: str) -> bool:
	home = str(Path.home())
	expanded = (
		path.replace("${HOME}", home).replace("$HOME", home).replace("~", home, 1)
	)
	normalized = posixpath.normpath(expanded.replace("\\", "/"))
	return normalized in {"/", "//", "/*", "//*", home, f"{home}/*"}


def is_catastrophic_rm(seg: list[str]) -> bool:
	if not seg or exe_name(seg[0]) != "rm":
		return False
	recursive = force = False
	paths: list[str] = []
	parse_opts = True
	for arg in seg[1:]:
		if arg == "--":
			parse_opts = False
			continue
		if parse_opts and arg.startswith("--"):
			recursive = recursive or arg == "--recursive"
			force = force or arg == "--force"
			continue
		if parse_opts and arg.startswith("-") and arg != "-":
			opts = arg.lstrip("-")
			recursive = recursive or ("r" in opts) or ("R" in opts)
			force = force or ("f" in opts)
			continue
		paths.append(arg)
	return recursive and force and any(catastrophic_path(p) for p in paths)


def git_subcommand(seg: list[str]) -> tuple[str | None, int]:
	"""Return (subcommand, index) after git global options."""
	if not seg or exe_name(seg[0]) != "git":
		return None, -1
	i = 1
	value_opts = {
		"-C",
		"-c",
		"--git-dir",
		"--work-tree",
		"--namespace",
		"--super-prefix",
	}
	while i < len(seg):
		tok = seg[i]
		name = tok.split("=", 1)[0]
		if name in value_opts:
			i += 1 if "=" in tok else 2
			continue
		if tok.startswith("-"):
			i += 1
			continue
		return tok.lower(), i
	return None, -1


def protected_push_target(args: list[str]) -> bool:
	for arg in args:
		if arg.startswith("-"):
			continue
		# remote name alone is not a protected ref
		candidate = arg
		if ":" in candidate:
			# refspec local:remote
			candidate = candidate.split(":", 1)[1]
		candidate = candidate.removeprefix("refs/heads/")
		candidate = candidate.removeprefix("origin/")
		if candidate in PROTECTED_REFS:
			return True
	return False


def has_force_flag(args: list[str]) -> bool:
	for arg in args:
		if arg in FORCE_FLAGS:
			return True
		if (
			arg.startswith("-")
			and not arg.startswith("--")
			and "f" in arg.lstrip("-")
		):
			return True
	return False


def evaluate(command: str) -> None:
	if RULESET_BYPASS.search(command):
		deny(
			"Blocked: admin / ruleset bypass is forbidden.",
			"AGENTS.md: never bypass GitHub rulesets or branch protections.",
		)
		return

	tokens = tokenize(command)
	if tokens is None:
		deny(
			"Blocked: shell command could not be parsed safely.",
			"Fix quoting/escaping and retry with an explicit command.",
		)
		return

	for seg in segments(tokens):
		if not seg:
			continue

		if is_catastrophic_rm(seg):
			deny(
				"Blocked catastrophic delete (rm -rf on / or $HOME).",
				"Use a narrow, explicit path. Never delete filesystem roots.",
			)
			return

		# gh --admin anywhere in this segment
		if exe_name(seg[0]) == "gh" and any(a == "--admin" for a in seg):
			deny(
				"Blocked: admin / ruleset bypass is forbidden.",
				"AGENTS.md: never bypass GitHub rulesets or branch protections.",
			)
			return

		sub, sub_i = git_subcommand(seg)
		if sub is None:
			continue

		args = seg[sub_i + 1 :]
		if any(a in SKIP_FLAGS for a in seg):
			deny(
				"Blocked: --no-verify / --no-gpg-sign is forbidden on this repository.",
				"AGENTS.md hard rule 10: never skip git hooks.",
			)
			return

		if sub == "push":
			if any(a == "--admin" for a in args):
				deny(
					"Blocked: admin / ruleset bypass is forbidden.",
					"AGENTS.md: never bypass GitHub rulesets or branch protections.",
				)
				return
			protected = protected_push_target(args)
			forced = has_force_flag(args)
			if protected and forced:
				deny(
					"Blocked: force-push to develop/main/legacy is forbidden.",
					"AGENTS.md hard stop: never force-push protected refs.",
				)
				return
			if protected:
				deny(
					"Blocked: direct push to develop/main/legacy is forbidden; use a feature branch and PR.",
					"AGENTS.md: never push directly to develop, main, or legacy.",
				)
				return

	allow()


def main() -> int:
	try:
		payload = json.load(sys.stdin)
	except json.JSONDecodeError:
		deny(
			"Shell hook received invalid JSON input.",
			"guard-shell.py could not parse stdin JSON; refusing the command.",
		)
		return 0

	command = payload.get("command")
	if not isinstance(command, str) or not command.strip():
		allow()
		return 0

	evaluate(command)
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
