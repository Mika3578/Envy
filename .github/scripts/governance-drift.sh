#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Weekly governance drift check (.github/workflows/governance-drift.yml).
#
# Runs the governance checks against the live repository, writes a Markdown
# report, then keeps one issue in step with it: opened or updated while drift
# lasts, closed by the first clean run. A check that exits 3 could not verify
# everything with this token (bypass actors): the run warns and never closes
# the issue on it. Exit status: 0 clean or only unverified, 1 drift, 2 the
# issues could not be read or written. Writes nothing but that issue.
#
#   GITHUB_REPOSITORY=owner/repo bash .github/scripts/governance-drift.sh [--dry-run]
#
# --dry-run reads the live repository but prints each write instead of
# sending it. Self-test: bash .github/scripts/governance-drift.selftest.sh
set -uo pipefail

cd "$(dirname "$0")/../.." || exit 2
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
export ISSUE_TITLE="${ISSUE_TITLE:-Governance drift (weekly check)}"
ruleset_id="${RULESET_ID:-16457466}"
run_url="${GITHUB_SERVER_URL:-https://github.com}/${repo}/actions/runs/${GITHUB_RUN_ID:-local}"
report="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/governance-drift.md"
dry_run=0
if [[ "${1:-}" = "--dry-run" ]]; then
	dry_run=1
fi
status=0
unverified=()

{
	printf 'Weekly governance check on %s%s%s ([run](%s)).\n\n' '`' "$(git rev-parse --short=12 HEAD)" '`' "$run_url"
	printf 'Fix the cause in a PR, or apply the maintainer command the failing check prints.\n\n'
} > "$report"

check() {
	local name="$1" out rc
	shift
	# A checker that is not in the tree yet (for example while this advisory
	# workflow lands before the governance scripts) is unverified, not drift.
	if [[ "$1" == python3 && "$2" == .github/scripts/* && ! -e "$2" ]]; then
		unverified+=("$name")
		printf -- '- [ ] **%s** (exit 3, not verified)\n\n  ```text\n  missing %s\n  ```\n' "$name" "$2" >> "$report"
		return
	fi
	if out=$("$@" 2>&1); then rc=0; else rc=$?; fi
	if [[ "$rc" -eq 0 ]]; then
		printf -- '- [x] %s\n' "$name" >> "$report"
		return
	fi
	if [[ "$rc" -eq 3 ]]; then
		unverified+=("$name")
	else
		status=1
	fi
	{
		printf -- '- [ ] **%s** (exit %s%s)\n\n  ```text\n' "$name" "$rc" "$([[ "$rc" -eq 3 ]] && echo ', not verified')"
		printf '%s\n' "$out" | tail -n 40 | sed 's/^/  /'
		printf '  ```\n'
	} >> "$report"
}

live_ruleset_matches_docs() {
	gh api "repos/${repo}/rulesets/${ruleset_id}" |
		python3 .github/scripts/check-agent-config.py --live-ruleset -
}

check "Agent instruction consistency" python3 .github/scripts/check-agent-config.py
check "Documented required checks match the live ruleset" live_ruleset_matches_docs
# --migration also prints the maintainer's PUT command when it is safe to apply.
check "Live ruleset matches .github/rulesets/protect-develop.desired.json" \
	python3 .github/scripts/audit-ruleset.py --repo "$repo" --ruleset-id "$ruleset_id" --migration
check "Markdown links" python3 .github/scripts/check-md-links.py
check "PR policy docs map" python3 .github/scripts/check-pr-policy.py --self-check

cat "$report"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
	cat "$report" >> "$GITHUB_STEP_SUMMARY"
fi

note=""
if [[ "$dry_run" -eq 1 ]]; then
	note="(dry run, nothing sent) "
fi

write() {
	if [[ "$dry_run" -eq 1 ]]; then
		echo "dry-run: gh api $*"
	elif ! gh api "$@" > /dev/null; then
		echo "::error::gh api $1 failed."
		exit 2
	fi
}

if ! number=$(gh api "repos/${repo}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" \
	--jq '[.[] | select(.pull_request == null and .title == env.ISSUE_TITLE)][0].number // empty'); then
	echo "::error::Cannot list the open issues of ${repo}."
	exit 2
fi

if [[ "$status" -ne 0 ]]; then
	if [[ -n "$number" ]]; then
		write -X PATCH "repos/${repo}/issues/${number}" -F "body=@${report}" && echo "${note}Updated issue #${number}."
	else
		write "repos/${repo}/issues" -f "title=${ISSUE_TITLE}" -F "body=@${report}" && echo "${note}Opened a drift issue."
	fi
	echo "::error::Governance drift found; see the issue and the report above."
	exit 1
fi

if [[ ${#unverified[@]} -gt 0 ]]; then
	message="No drift in what the workflow token can read, but not verified: ${unverified[*]} (see the report)."
	{
		printf '%s\n\n' "$message"
		printf 'Verify by hand ([run](%s)), then close this issue when the bypass actors are readable again.\n\n' "$run_url"
		cat "$report"
	} > "${report}.unverified"
	if [[ -n "$number" ]]; then
		# Update the existing issue body instead of posting a new comment on every
		# weekly run while bypass actors stay unread. One issue stays open.
		write -X PATCH "repos/${repo}/issues/${number}" -F "body=@${report}.unverified"
		echo "${note}Updated issue #${number} (unverified); left open."
	fi
	echo "::warning::${message}"
	exit 0
fi

if [[ -n "$number" ]]; then
	write "repos/${repo}/issues/${number}/comments" -f "body=No drift in ${run_url}; closing."
	write -X PATCH "repos/${repo}/issues/${number}" -f state=closed -f state_reason=completed
	echo "${note}Closed issue #${number}."
fi
echo "No governance drift."
