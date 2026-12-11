#!/bin/sh
# Run an agent hook script from this directory with the first working
# Python 3 (python3 on Linux/macOS; python or the py launcher on Windows).
# Usage: agent-hook.sh <script.py>  -- the hook payload passes through stdin.
# Without Python, hooks are defence in depth and must not lock an agent out of
# ordinary work, but the command guard cannot vouch for the commands it exists
# for: git push/commit/merge/rebase, any gh command and the merge train are
# refused (exit 2) until Python 3.9+ is installed; everything else passes.
# The GitHub ruleset stays the security boundary.
dir=$(dirname "$0")
script="$dir/$1"
for py in python3 python; do
	if "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' </dev/null >/dev/null 2>&1; then
		exec "$py" "$script"
	fi
done
# Check the py launcher like the others: one without a Python 3 runtime exits
# with its own error code, which agents treat as "allow".
if command -v py >/dev/null 2>&1 &&
	py -3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' </dev/null >/dev/null 2>&1; then
	exec py -3 "$script"
fi
[ "$1" = agent-guard.py ] || {
	echo "agent hook skipped: no Python 3.9+ found" >&2
	exit 0
}
payload=$(cat)
# One token per [^ ;&|]+ so "git status && echo merge" is not a push.
guarded='(^|[^[:alnum:]_.-])(git[[:space:]]+([^[:space:];&|]+[[:space:]]+)*(push|commit|merge|rebase)([^[:alnum:]_-]|$)|gh[[:space:]]|merge-train)'
cursor=false
case $payload in *'"cursor_version"'*) cursor=true ;; esac
if printf '%s' "$payload" | grep -Eq -e "$guarded" -e '--no-verify|--no-gpg-sign'; then
	message="Blocked by the Envy agent guard: no Python 3.9+ found, so git push/commit/merge/rebase, gh and merge-train commands are refused until Python is installed."
	if $cursor; then
		printf '{"permission": "deny", "user_message": "%s", "agent_message": "%s"}\n' "$message" "$message"
	fi
	echo "$message" >&2
	exit 2
fi
$cursor && printf '{"permission": "allow"}\n'
echo "agent guard degraded: no Python 3.9+ found; only non-git, non-gh commands pass" >&2
exit 0
