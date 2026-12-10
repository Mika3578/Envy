#!/usr/bin/env bash
# Self-test for agent-hook.sh: with Python it runs the real hook; without
# Python the guard refuses git push/commit/merge/rebase, gh and merge-train
# commands and lets everything else pass, in the Claude Code and Cursor reply
# formats. Run: bash .github/scripts/agent-hook.selftest.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
hook="$here/agent-hook.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# A PATH with the shell tools the wrapper needs and no python3, python or py.
# Git Bash on Windows: its /usr/bin has them and no Python (copied .exe files
# would not find their DLLs). Elsewhere: symlinks in a private directory.
mkdir "$tmp/bin" "$tmp/stubs"
case $(uname -s) in
MINGW* | MSYS* | CYGWIN*) nopy=/usr/bin ;;
*)
	nopy="$tmp/bin"
	for tool in dirname cat grep; do
		ln -s "$(command -v "$tool")" "$tmp/bin/$tool"
	done
	;;
esac
for py in python3 python py; do
	PATH=$nopy command -v "$py" >/dev/null 2>&1 && { echo "FAIL: $nopy has $py"; exit 1; }
done
# Interpreters that exist but cannot run a script: the Windows Store alias for
# python3/python, and a py launcher without a Python 3 runtime.
printf '#!/bin/sh\necho "Python was not found; run without arguments to install from the Microsoft Store" >&2\nexit 9009\n' >"$tmp/stubs/python3"
cp "$tmp/stubs/python3" "$tmp/stubs/python"
printf '#!/bin/sh\necho "No suitable Python runtime found" >&2\nexit 103\n' >"$tmp/stubs/py"
chmod +x "$tmp/stubs/python3" "$tmp/stubs/python" "$tmp/stubs/py"
fail=0

run() { # run MODE SCRIPT PAYLOAD -> sets status, out, err
	local mode=$1 script=$2 payload=$3 path=$PATH
	[[ $mode == nopy ]] && path=$nopy
	[[ $mode == stubs ]] && path="$tmp/stubs:$nopy"
	out=$(printf '%s' "$payload" | PATH=$path /bin/sh "$hook" "$script" 2>"$tmp/err")
	status=$?
	err=$(cat "$tmp/err")
}

expect() { # expect LABEL WANT_STATUS [STDOUT_REGEX]
	local label=$1 want=$2 regex=${3:-}
	if [[ $status != "$want" ]]; then
		echo "FAIL: $label: exit $status, want $want (stderr: $err)"
		fail=1
	elif [[ -n $regex && ! $out =~ $regex ]]; then
		echo "FAIL: $label: stdout '$out' does not match $regex"
		fail=1
	fi
}

claude() { printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$1"; }
cursor() { printf '{"cursor_version":"1.0","command":"%s"}' "$1"; }

run nopy agent-guard.py "$(claude 'git push origin feature')"
expect "no python: push refused" 2
[[ $err == *"no Python 3.9+"* ]] || { echo "FAIL: refusal names the missing Python"; fail=1; }
run nopy agent-guard.py "$(claude 'git -C repo commit -m x')"
expect "no python: commit with -C refused" 2
run nopy agent-guard.py "$(claude 'gh pr view 1')"
expect "no python: gh refused" 2
run nopy agent-guard.py "$(claude 'python3 .github/scripts/merge-train.py run --order 1 --execute')"
expect "no python: merge train refused" 2
run nopy agent-guard.py "$(claude 'ls -la && git status && echo merge')"
expect "no python: read-only git passes" 0
run nopy agent-guard.py "$(claude 'ssh-keygen -l -f key.pub')"
expect "no python: ssh is not gh" 0
run nopy agent-guard.py "$(cursor 'git status')"
expect "no python: cursor allow reply" 0 '"permission": "allow"'
run nopy agent-guard.py "$(cursor 'gh pr merge 1 --squash')"
expect "no python: cursor deny reply" 2 '"permission": "deny"'
run nopy agent-edit-check.py '{"tool_input":{"file_path":"x.cpp"}}'
expect "no python: edit check skipped" 0
run stubs agent-guard.py "$(claude 'git push origin feature')"
expect "store alias and py without runtime: push refused" 2
run stubs agent-guard.py "$(claude 'git status')"
expect "store alias and py without runtime: read-only git passes" 0
python_ok=false
for py in python3 python "py -3"; do
	$py -c 'import sys; sys.exit(sys.version_info < (3, 9))' </dev/null >/dev/null 2>&1 && python_ok=true
done
if $python_ok; then
	run py agent-guard.py "$(claude 'git push --force origin feature')"
	expect "python: real guard blocks a force push" 2
	run py agent-guard.py "$(claude 'gh pr view 1')"
	expect "python: real guard allows gh pr view" 0
fi

if ((fail)); then
	exit 1
fi
echo "agent-hook.selftest passed"
