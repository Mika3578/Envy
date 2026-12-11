#!/usr/bin/env bash
# Regression tests for governance-drift.sh with a fake `gh` (offline; no
# GitHub call). Each case sets the live ruleset and the open issues, then
# checks the exit status and the exact issue writes.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$(uname -s)" in
MINGW* | MSYS* | CYGWIN*)
	# audit-ruleset.py runs gh from Python, and Windows Python starts the real
	# gh.exe, never this bash fake. governance-drift.sh runs on Linux in CI.
	echo "SKIP governance-drift.selftest: Windows Python cannot start the fake gh"
	exit 0
	;;
esac
root=$(pwd)
tmp=$(mktemp -d)

mkdir -p "$tmp/bin"

cat > "$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
# Fake `gh api`: reads are served from fixtures, writes are logged.
[[ "$1" = "api" ]] || { echo "fake gh: only 'api' is supported" >&2; exit 64; }
shift
path="" jq_expr="" write=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--jq) jq_expr="$2"; shift 2 ;;
		-X) [[ "$2" != "GET" ]] && write=1; shift 2 ;;
		-f|-F) write=1
			if [[ "$2" == body=@* ]]; then
				[[ -s "${2#body=@}" ]] || { echo "fake gh: empty body file" >&2; exit 65; }
			fi
			shift 2 ;;
		*) path="$1"; shift ;;
	esac
done
if [[ "$write" = 1 ]]; then
	echo "WRITE $path" >> "$FAKE_LOG"
	exit 0
fi
case "$path" in
	*/rulesets/*) data="$FAKE_RULESET" ;;
	*/issues\?*) [[ "${FAKE_ISSUES_FAIL:-0}" = 1 ]] && { echo "HTTP 502" >&2; exit 1; }
		data="$FAKE_ISSUES" ;;
	*) echo "fake gh: unexpected read $path" >&2; exit 66 ;;
esac
if [[ -n "$jq_expr" ]]; then jq -r "$jq_expr" "$data"; else cat "$data"; fi
GH
chmod +x "$tmp/bin/gh"

# Stub governance checkers so this PR can land before the #488 script tree.
# Real checkers remain owned by the governance core; missing ones are unverified
# in production, and these stubs make the offline self-test deterministic.
install_stub_checkers() {
	mkdir -p "$root/.github/scripts"
	for s in check-agent-config.py check-md-links.py check-pr-policy.py; do
		if [[ ! -e "$root/.github/scripts/$s" ]]; then
			printf '#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n' > "$root/.github/scripts/$s"
			chmod +x "$root/.github/scripts/$s"
			echo "$root/.github/scripts/$s" >> "$tmp/stubbed"
		fi
	done
}
remove_stub_checkers() {
	if [[ -f "$tmp/stubbed" ]]; then
		while read -r f; do rm -f "$f"; done < "$tmp/stubbed"
		rm -f "$tmp/stubbed"
	fi
}
trap 'remove_stub_checkers; rm -rf "$tmp"' EXIT

: > "$tmp/stubbed"

# A live ruleset equal to the committed target, and one with approval drift.
jq '{id: 16457466, name, target, enforcement, conditions, rules, bypass_actors: (.bypass_actors // [])}' \
	.github/rulesets/protect-develop.desired.json > "$tmp/clean.json"
jq '.rules |= map(if .type == "pull_request" then .parameters.required_approving_review_count = 0 else . end)' \
	"$tmp/clean.json" > "$tmp/drift.json"
jq 'del(.bypass_actors)' "$tmp/clean.json" > "$tmp/hidden.json"
echo '[]' > "$tmp/no-issue.json"
cat > "$tmp/open-issue.json" <<'JSON'
[{"number": 3, "title": "Governance drift (weekly check)", "pull_request": {"url": "x"}},
 {"number": 5, "title": "Something else", "pull_request": null},
 {"number": 7, "title": "Governance drift (weekly check)", "pull_request": null}]
JSON
cat > "$tmp/pr-only.json" <<'JSON'
[{"number": 3, "title": "Governance drift (weekly check)", "pull_request": {"url": "x"}}]
JSON

fail=0
run_case() {
	local name="$1" ruleset="$2" issues="$3" want_status="$4" want_writes="$5" issues_fail="${6:-0}"
	local got_status got_writes
	: > "$tmp/log"
	set +e
	PATH="$tmp/bin:$PATH" FAKE_LOG="$tmp/log" FAKE_RULESET="$tmp/$ruleset" FAKE_ISSUES="$tmp/$issues" \
		FAKE_ISSUES_FAIL="$issues_fail" GITHUB_REPOSITORY=Mika3578/Envy RUNNER_TEMP="$tmp" \
		GITHUB_STEP_SUMMARY='' bash "$root/.github/scripts/governance-drift.sh" > "$tmp/out" 2>&1
	got_status=$?
	set -e
	got_writes=$(paste -sd' ' "$tmp/log")
	if [[ "$got_status" = "$want_status" ]] && [[ "$got_writes" = "$want_writes" ]]; then
		echo "OK   $name (exit $got_status; writes: ${got_writes:-none})"
	else
		echo "FAIL $name: exit $got_status (want $want_status); writes '${got_writes}' (want '${want_writes}')"
		sed 's/^/     /' "$tmp/out"
		fail=1
	fi
}

install_stub_checkers
run_case "clean, no issue: nothing written" clean.json no-issue.json 0 ""
run_case "clean, open issue: comment and close it" clean.json open-issue.json 0 \
	"WRITE repos/Mika3578/Envy/issues/7/comments WRITE repos/Mika3578/Envy/issues/7"
run_case "drift, no issue: open one" drift.json no-issue.json 1 "WRITE repos/Mika3578/Envy/issues"
run_case "drift, open issue: update it, never the PR" drift.json open-issue.json 1 \
	"WRITE repos/Mika3578/Envy/issues/7"
run_case "drift, same title only on a PR: open an issue" drift.json pr-only.json 1 \
	"WRITE repos/Mika3578/Envy/issues"
run_case "issue list unreadable: fail without writing" drift.json no-issue.json 2 "" 1

if ! grep -q 'required_approving_review_count: live=0 desired=1' "$tmp/governance-drift.md"; then
	echo "FAIL the report does not name the approval drift"
	fail=1
fi

run_case "bypass actors hidden, no issue: warn, write nothing" hidden.json no-issue.json 0 ""
grep -q '::warning::.*not verified' "$tmp/out" || { echo "FAIL hidden bypass actors: no warning"; fail=1; }
run_case "bypass actors hidden, open issue: update body, never close" hidden.json open-issue.json 0 \
	"WRITE repos/Mika3578/Envy/issues/7"

exit "$fail"
