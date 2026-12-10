#!/usr/bin/env python3
"""Pre-execution guard for agent shell commands (Claude Code, Cursor).

Blocks the git and gh commands that AGENTS.md forbids: pushes to protected
branches or upstream, force-pushes, hook or signing bypasses, admin/auto or
non-squash merges, approvals, ruleset and settings writes, and AI attribution
in commit messages. Here-document bodies are data unless a shell reads them
(then they are checked as commands) or git commit reads them with -F - (then
they are checked as the message). It is defence in depth only: the GitHub
ruleset is the security boundary, and command parsing cannot see through
every shell trick.

Reads the hook payload (JSON) on stdin: Claude Code and Codex send
{"tool_input": {"command": ...}}; Cursor (which also loads the Claude Code
hooks) adds "cursor_version" and may send {"command": ...}. A blocked command
exits 2 with the reason on stderr, plus a {"permission": "deny"} reply for
Cursor; an allowed one exits 0, with {"permission": "allow"} for Cursor,
whose permission hooks treat a missing reply as invalid.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys

PROTECTED_BRANCHES = {"develop", "main", "legacy"}
SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", "|&", ";;"}
AI_NAMES = r"(?:claude|anthropic|copilot|cursor|codex|openai|chatgpt|gemini|devin|aider|windsurf)"
AI_TRAILER_RE = re.compile(rf"co-authored-by:[^\n]*\b{AI_NAMES}\b", re.I)
PROMO_RE = re.compile(r"\b(?:generated|created)[ -](?:with|by)\b", re.I)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
GIT_VALUE_OPTIONS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
PUSH_VALUE_OPTIONS = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
COMMIT_VALUE_SHORT = set("mFCct")
SHELL_PROGRAMS = {"bash", "sh", "zsh", "dash", "pwsh", "powershell"}
HEREDOC_RE = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")
COMMIT_VALUE_LONG = {
    "--message", "--file", "--reuse-message", "--reedit-message", "--fixup", "--squash",
    "--author", "--date", "--trailer", "--cleanup", "--template", "--pathspec-from-file",
}


class Blocked(Exception):
    pass


def tokens(command: str, escapes: bool = True) -> list[str]:
    """Shell-like tokens; an unquoted newline is a separator token.

    escapes=False reads a backslash literally, as PowerShell does, so a
    Windows path such as C:\\src\\Envy keeps its separators.
    """
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars="();<>|&\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        if not escapes:
            lexer.escape = ""
        return list(lexer)
    except ValueError:
        return command.replace("\n", " ; ").split()


def split_heredocs(command: str) -> tuple[str, list[tuple[str, str]]]:
    """Separate here-document bodies from the command lines.

    Returns the command without the bodies and, for each body, the line that
    opened it. Only markers outside quotes count; if a body has no closing
    delimiter the command is returned unchanged, so nothing is hidden.
    """
    lines = command.split("\n")
    kept: list[str] = []
    bodies: list[tuple[str, str]] = []
    quote = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        i += 1
        markers = []
        j = 0
        while j < len(line):
            char = line[j]
            if quote == "'":
                quote = "" if char == "'" else quote
            elif char == "\\":
                j += 1
            elif quote == '"':
                quote = "" if char == '"' else quote
            elif char in "'\"":
                quote = char
            elif line.startswith("<<", j) and not line.startswith("<<<", j) and (j == 0 or line[j - 1] != "<"):
                match = HEREDOC_RE.match(line, j)
                if match:
                    markers.append((match.group(1) == "-", match.group(3)))
                    j = match.end() - 1
            j += 1
        for strip_tabs, delimiter in markers:
            body: list[str] = []
            while i < len(lines):
                candidate = lines[i].lstrip("\t") if strip_tabs else lines[i]
                i += 1
                if candidate == delimiter:
                    break
                body.append(lines[i - 1])
            else:
                return command, []
            bodies.append((line, "\n".join(body)))
    return "\n".join(kept), bodies


def segments(command: str, escapes: bool = True) -> list[list[str]]:
    out: list[list[str]] = []
    current: list[str] = []
    for token in tokens(command, escapes):
        if token in SEPARATORS or (token and set(token) <= set("\n;&|()")):
            if current:
                out.append(current)
            current = []
        else:
            current.append(token)
    if current:
        out.append(current)
    return out


def program(name: str) -> str:
    base = re.split(r"[\\/]", name)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def strip_prefix(argv: list[str]) -> list[str]:
    """Drop VAR=value assignments and wrappers such as env, command, sudo."""
    i = 0
    while i < len(argv):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[i]):
            i += 1
        elif program(argv[i]) in {"env", "command", "sudo", "nohup", "time", "exec"}:
            i += 1
        else:
            break
    return argv[i:]


def current_branch(cwd: str | None) -> str | None:
    try:
        result = subprocess.run(
            ["git", "symbolic-ref", "--short", "-q", "HEAD"],
            cwd=cwd or None, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None


def branch_of(ref: str) -> str:
    ref = ref.lstrip("+")
    for prefix in ("refs/heads/", "heads/"):
        if ref.startswith(prefix):
            return ref[len(prefix):]
    return ref


def check_git_config_values(values: list[str]) -> None:
    for value in values:
        key, _, setting = value.partition("=")
        key = key.lower()
        if key == "commit.gpgsign" and setting.lower() in {"false", "no", "off", "0"}:
            raise Blocked("turning commit signing off is forbidden; report the signing failure instead")
        if key == "core.hookspath":
            raise Blocked("overriding core.hooksPath for one command bypasses git hooks")


def check_git(argv: list[str], cwd: str | None) -> None:
    i, config_values = 1, []
    while i < len(argv) and argv[i].startswith("-"):
        option = argv[i]
        if option == "-c" and i + 1 < len(argv):
            config_values.append(argv[i + 1])
        if option == "-C" and i + 1 < len(argv):
            # Git runs the subcommand in that directory, so read the branch there.
            cwd = os.path.join(cwd or os.getcwd(), argv[i + 1])
        if option in GIT_VALUE_OPTIONS:
            i += 2
            continue
        i += 1
    check_git_config_values(config_values)
    if i >= len(argv):
        return
    sub, args = argv[i], argv[i + 1:]
    if "--no-verify" in args and sub in {"push", "commit", "merge", "rebase", "cherry-pick", "revert", "am"}:
        raise Blocked(f"git {sub} --no-verify bypasses hooks")
    if "--no-gpg-sign" in args:
        raise Blocked("--no-gpg-sign is forbidden; report the signing failure instead")
    if sub == "push":
        check_push(args, cwd)
    elif sub == "commit":
        check_commit(args)
    elif sub == "config":
        positional = [a for a in args if not a.startswith("-")]
        if len(positional) >= 2:
            check_git_config_values([f"{positional[0]}={positional[1]}"])


def check_push(args: list[str], cwd: str | None) -> None:
    positional: list[str] = []
    remotes: list[str] = []
    deleting = False
    skip = False
    for index, arg in enumerate(args):
        if skip:
            skip = False
            continue
        if arg in PUSH_VALUE_OPTIONS:
            if arg == "--repo" and index + 1 < len(args):
                remotes.append(args[index + 1])
            skip = True
            continue
        if arg.startswith("--repo="):
            remotes.append(arg.split("=", 1)[1])
            continue
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in {"--force", "--force-with-lease", "--force-if-includes", "--mirror", "--all", "--branches"}:
                raise Blocked(f"git push {name} is forbidden; push the work branch fast-forward only")
            if name == "--delete":
                deleting = True
        elif arg.startswith("-") and len(arg) > 1:
            if "f" in arg[1:]:
                raise Blocked("git push -f is forbidden; push the work branch fast-forward only")
            if "d" in arg[1:]:
                deleting = True
        else:
            positional.append(arg)
    if positional:
        remotes.append(positional[0])
    for remote in remotes:
        if remote == "upstream" or re.search(r"getenvy/envy", remote, re.I):
            raise Blocked("never push to the upstream repository")
    refspecs = positional[1:]
    for spec in refspecs:
        if spec.startswith("+"):
            raise Blocked("a '+' refspec force-pushes; push fast-forward only")
        destination = spec.split(":", 1)[1] if ":" in spec else spec
        if spec.startswith(":"):
            deleting = True
        target = branch_of(destination)
        if target == "HEAD":
            target = current_branch(cwd) or ""
        if target in PROTECTED_BRANCHES:
            verb = "delete" if deleting else "push to"
            raise Blocked(f"never {verb} {target}; land changes through a pull request")
    if not refspecs:
        branch = current_branch(cwd)
        if branch in PROTECTED_BRANCHES:
            raise Blocked(f"the current branch is {branch}; never push it directly")


def check_commit(args: list[str]) -> None:
    messages: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("--"):
            name, eq, value = arg.partition("=")
            if name in {"--message", "--trailer"}:
                if eq:
                    messages.append(value)
                elif i + 1 < len(args):
                    messages.append(args[i + 1])
                    i += 1
            elif name in COMMIT_VALUE_LONG and not eq:
                i += 1
        elif arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            for position, char in enumerate(cluster):
                if char == "n":
                    raise Blocked("git commit -n (--no-verify) bypasses hooks")
                if char in COMMIT_VALUE_SHORT:
                    rest = cluster[position + 1:]
                    value = rest if rest else (args[i + 1] if i + 1 < len(args) else "")
                    if not rest:
                        i += 1
                    if char == "m":
                        messages.append(value)
                    break
        i += 1
    for message in messages:
        check_message(message)


def check_message(message: str) -> None:
    if AI_TRAILER_RE.search(message):
        raise Blocked("AI tools are not Git co-authors; drop the Co-authored-by trailer")
    if PROMO_RE.search(message):
        raise Blocked("no 'Generated with' / 'Created by' signatures in commit messages")


def api_method(args: list[str]) -> tuple[str, str, list[str]]:
    method, path, fields = "", "", []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"-X", "--method"} and i + 1 < len(args):
            method = args[i + 1].upper()
            i += 2
            continue
        if arg.startswith("--method="):
            method = arg.split("=", 1)[1].upper()
        elif arg.startswith("-X") and len(arg) > 2:
            method = arg[2:].upper()
        elif arg in {"-f", "-F", "--field", "--raw-field", "--input"} and i + 1 < len(args):
            fields.append(args[i + 1])
            i += 2
            continue
        elif arg.startswith(("--field=", "--raw-field=", "--input=")):
            fields.append(arg.split("=", 1)[1])
        elif arg in {"-H", "--header", "-q", "--jq", "-t", "--template", "--hostname", "--cache", "-p", "--preview"}:
            i += 2
            continue
        elif not arg.startswith("-") and not path:
            path = arg
        i += 1
    if not method:
        method = "POST" if fields else "GET"
    return method, path, fields


def check_gh(argv: list[str]) -> None:
    args = argv[1:]
    if args[:2] == ["pr", "merge"]:
        rest = args[2:]
        for flag in ("--admin", "--auto", "--merge", "--rebase", "-m", "-r"):
            if flag in rest:
                raise Blocked(f"gh pr merge {flag} is forbidden; only the maintainer merges, squash only")
    if args[:2] == ["pr", "review"] and any(a in {"--approve", "-a"} for a in args[2:]):
        raise Blocked("agents never approve pull requests")
    if args[:2] in (["repo", "edit"], ["secret", "set"], ["secret", "delete"], ["variable", "set"], ["variable", "delete"]):
        raise Blocked(f"gh {' '.join(args[:2])} changes repository settings or secrets")
    if args[:1] == ["api"]:
        method, path, fields = api_method(args[1:])
        lowered = path.lower()
        joined = " ".join(fields).lower()
        if method in WRITE_METHODS:
            if "rulesets" in lowered or re.search(r"branches/[^/]+/protection", lowered):
                raise Blocked("ruleset and branch-protection writes are maintainer-only")
            if "auto_merge" in lowered:
                raise Blocked("auto-merge is forbidden; the maintainer merges with a curated squash body")
            if re.search(r"/pulls/\d+/merge\b", lowered) and re.search(r"merge_method=(?:merge|rebase)", joined):
                raise Blocked("only squash merges are allowed on develop")
            if re.search(r"/pulls/\d+/reviews\b", lowered) and "approve" in joined:
                raise Blocked("agents never approve pull requests")
            if re.fullmatch(r"/?repos/[^/]+/[^/]+/?", lowered) and method == "PATCH":
                raise Blocked("repository settings are maintainer-only")


def check_segment(argv: list[str], cwd: str | None, depth: int = 0) -> None:
    argv = strip_prefix(argv)
    if not argv:
        return
    name = program(argv[0])
    if name in {"bash", "sh", "zsh", "dash"} and depth < 2:
        for index, arg in enumerate(argv[1:-1], start=1):
            if arg in {"-c", "-lc", "-ec"}:
                check_command(argv[index + 1], cwd, depth + 1, escapes=True)
        return
    if name in {"pwsh", "powershell"} and depth < 2:
        for index, arg in enumerate(argv[1:-1], start=1):
            if arg.lower() in {"-command", "-c"}:
                check_command(argv[index + 1], cwd, depth + 1, escapes=False)
        return
    if name == "git":
        check_git(argv, cwd)
    elif name == "gh":
        check_gh(argv)


def check_command(command: str, cwd: str | None, depth: int = 0, escapes: bool = True) -> None:
    """escapes: backslash is an escape (POSIX shells), not PowerShell."""
    command, bodies = split_heredocs(command)
    for argv in segments(command, escapes):
        check_segment(argv, cwd, depth)
    # A here-document is data (a file, a PR body) unless a shell reads it as a
    # script; a commit message fed with -F - is checked like -m.
    for opener, body in bodies:
        for argv in segments(opener, escapes):
            argv = strip_prefix(argv)
            if not argv:
                continue
            name = program(argv[0])
            if name in SHELL_PROGRAMS and depth < 2:
                check_command(body, cwd, depth + 1, escapes=name not in {"pwsh", "powershell"})
            elif name == "git" and "commit" in argv:
                check_message(body)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    if not isinstance(payload, dict):
        return 0
    cursor = "cursor_version" in payload
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    command = tool_input.get("command") or payload.get("command") or ""
    if isinstance(command, list):
        command = shlex.join(str(part) for part in command)
    cwd = payload.get("cwd") or tool_input.get("working_directory") or os.environ.get("CLAUDE_PROJECT_DIR")
    try:
        if isinstance(command, str) and command.strip():
            # Claude Code's PowerShell tool: a backslash is a path separator there.
            check_command(command, cwd, escapes=payload.get("tool_name") != "PowerShell")
    except Blocked as reason:
        message = f"Blocked by the Envy agent guard (AGENTS.md): {reason}"
        if cursor:
            print(json.dumps({"permission": "deny", "user_message": message, "agent_message": message}))
        print(message, file=sys.stderr)
        return 2
    if cursor:
        print(json.dumps({"permission": "allow"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
