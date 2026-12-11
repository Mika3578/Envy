#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run the Linux-side repository checks that match the current diff, in one go.
#
#   bash .github/scripts/run-local-checks.sh [--base REV]
#        [--title "type(scope): summary" --body-file PR_BODY.md] [--plan]
#
# The diff is REV (default: merge-base with origin/develop) against the working
# tree, untracked files included. Checks that read commits (encoding,
# attribution, format, PR policy) see HEAD only: commit before relying on them.
# Every check prints PASS, FAIL or SKIP with the reason; a SKIP is not a pass,
# so report it as not run. Exit status: 0 no failure, 1 a check failed, 2 usage.
# Missing tools: bash .github/scripts/install-lint-tools.sh DIR installs the
# pinned actionlint, shellcheck and ruff into DIR/bin; add that to PATH.
#
# --plan prints the selected checks without running them. --files-from FILE
# (with --plan only) takes the changed paths from FILE, one per line; the
# self-test uses it: bash .github/scripts/run-local-checks.selftest.sh
set -uo pipefail

cd "$(dirname "$0")/../.." || exit 2

usage() {
	sed -n '4,6p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

base_arg="" title="" body_file="" plan=0 files_from=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--base) [[ $# -ge 2 ]] || usage; base_arg="$2"; shift 2 ;;
	--title) [[ $# -ge 2 ]] || usage; title="$2"; shift 2 ;;
	--body-file) [[ $# -ge 2 ]] || usage; body_file="$2"; shift 2 ;;
	--plan) plan=1; shift ;;
	--files-from) [[ $# -ge 2 ]] || usage; files_from="$2"; shift 2 ;;
	-h | --help) usage ;;
	*) echo "run-local-checks: unknown argument: $1" >&2; usage ;;
	esac
done
if [[ -n "$files_from" && "$plan" -eq 0 ]]; then
	echo "run-local-checks: --files-from needs --plan" >&2
	exit 2
fi
if [[ -n "$title" && -z "$body_file" ]] || [[ -z "$title" && -n "$body_file" ]]; then
	echo "run-local-checks: --title and --body-file go together" >&2
	exit 2
fi

changed=()
base=""
if [[ -n "$files_from" ]]; then
	mapfile -t changed < "$files_from" || exit 2
	base="BASE"
else
	if [[ -n "$base_arg" ]]; then
		base=$(git rev-parse --verify --quiet --end-of-options "${base_arg}^{commit}") || {
			echo "run-local-checks: not a commit: $base_arg" >&2
			exit 2
		}
	else
		base=$(git merge-base origin/develop HEAD 2>/dev/null) || {
			echo "run-local-checks: no origin/develop; run 'git fetch origin develop' or pass --base" >&2
			exit 2
		}
	fi
	mapfile -t changed < <(
		{
			git diff --name-only "$base" --
			git ls-files --others --exclude-standard
		} | sort -u
	)
fi

has() { # has REGEX: a changed path matches the extended regex
	local f
	for f in "${changed[@]}"; do
		[[ "$f" =~ $1 ]] && return 0
	done
	return 1
}

shell_scripts=()
for f in "${changed[@]}"; do
	if [[ "$f" == *.sh && "$f" != Services/* && ( -n "$files_from" || -f "$f" ) ]]; then
		shell_scripts+=("$f")
	fi
done

# Each selected check: name, then the command as one string for display.
names=() cmds=() reasons=()
add() { names+=("$1"); cmds+=("$2"); reasons+=(""); }
skip() { names+=("$1"); cmds+=(""); reasons+=("$2"); }

add "whitespace" "git diff --check $base"
add "agent config" "python3 .github/scripts/check-agent-config.py"
add "PR policy map" "python3 .github/scripts/check-pr-policy.py --self-check"
add "Markdown links" "python3 .github/scripts/check-md-links.py"
add "encoding" "BASE_SHA=$base bash .github/scripts/check-source-encoding.sh"
add "attribution" "python3 .github/scripts/check-agent-attribution.py --from $base --to HEAD"
# The extensions format-check.sh formats; it ignores .cc, .hh, .hxx and .inl.
if has '\.(c|cpp|cxx|h|hpp)$'; then
	add "format" "BASE_SHA=$base HEAD_SHA=HEAD bash .github/scripts/format-check.sh"
fi
if has '^\.github/workflows/'; then
	add "actionlint" "actionlint"
	if [[ -f .github/scripts/check-workflow-permissions.py ]]; then
		add "workflow permissions" "python3 .github/scripts/check-workflow-permissions.py"
	else
		skip "workflow permissions" "checker is not on this revision"
	fi
fi
if has '\.py$|^ruff\.toml$'; then
	add "ruff" "ruff check"
fi
if [[ ${#shell_scripts[@]} -gt 0 ]]; then
	add "shellcheck" "shellcheck ${shell_scripts[*]}"
fi
if has '^\.github/scripts/'; then
	add "script self-tests" "self-tests"
fi
if has '^tools/interop/'; then
	add "interop tests" "cd tools/interop && python3 -m pytest -q"
fi
if has '^Remote/.+\.(js|mjs|cjs|json|html?)$'; then
	add "Remote tests" "cd Remote/tests && npm test"
fi
if [[ -n "$title" ]]; then
	add "PR policy" "python3 .github/scripts/check-pr-policy.py --base $base --head HEAD --title <title> --body-file $body_file"
else
	skip "PR policy" "pass --title and --body-file to check the PR title and body"
fi

if [[ "$plan" -eq 1 ]]; then
	for i in "${!names[@]}"; do
		if [[ -n "${cmds[$i]}" ]]; then
			printf 'run   %s\n' "${names[$i]}"
		else
			printf 'skip  %s: %s\n' "${names[$i]}" "${reasons[$i]}"
		fi
	done
	exit 0
fi

if [[ -n "$(git status --porcelain --untracked-files=no)" ]]; then
	echo "note: uncommitted changes; encoding, attribution, format and PR policy check HEAD only"
fi

need() { # need TOOL: print a skip reason when TOOL is missing
	command -v "$1" >/dev/null 2>&1 && return 0
	echo "$1 not on PATH (bash .github/scripts/install-lint-tools.sh DIR, then add DIR/bin to PATH)"
	return 1
}

selftest_skips=()
run_selftests() { # a self-test that skips cases still passes; its skips are reported
	local t out status skip rc=0
	for t in .github/scripts/*.selftest.py .github/scripts/*.selftest.sh; do
		status=0
		if [[ "$t" == *.py ]]; then
			out=$(python3 "$t" 2>&1) || status=$?
		else
			out=$(bash "$t" 2>&1) || status=$?
		fi
		if ((status)); then
			echo "FAIL $t (rerun it alone for the output)"
			rc=1
			continue
		fi
		skip=$(grep -Eo '^SKIP .*|skipped=[0-9]+' <<<"$out" | head -n 1) || true
		if [[ -n "$skip" ]]; then
			echo "SKIP $t: $skip"
			selftest_skips+=("SKIP  self-test ${t##*/}: $skip (rerun it alone for the reason)")
		fi
	done
	return "$rc"
}

run_check() { # run_check NAME: runs it; prints its output; returns its status
	case "$1" in
	"whitespace") git diff --check "$base" -- ;;
	"agent config") python3 .github/scripts/check-agent-config.py ;;
	"PR policy map") python3 .github/scripts/check-pr-policy.py --self-check ;;
	"Markdown links") python3 .github/scripts/check-md-links.py ;;
	"encoding") BASE_SHA="$base" bash .github/scripts/check-source-encoding.sh ;;
	"attribution") python3 .github/scripts/check-agent-attribution.py --from "$base" --to HEAD ;;
	"format") BASE_SHA="$base" HEAD_SHA=HEAD bash .github/scripts/format-check.sh ;;
	"actionlint") actionlint ;;
	"workflow permissions") python3 .github/scripts/check-workflow-permissions.py ;;
	"ruff") ruff check ;;
	"shellcheck") shellcheck "${shell_scripts[@]}" ;;
	"script self-tests") run_selftests ;;
	"interop tests") (cd tools/interop && python3 -m pytest -q) ;;
	"Remote tests") (cd Remote/tests && npm test) ;;
	"PR policy")
		python3 .github/scripts/check-pr-policy.py --base "$base" --head HEAD \
			--title "$title" --body-file "$body_file"
		;;
	*) echo "run-local-checks: no runner for $1" >&2; return 2 ;;
	esac
}

missing_tool() { # missing_tool NAME: prints a skip reason when NAME cannot run here
	case "$1" in
	"format")
		local major="${CLANG_FORMAT_MAJOR:-18}"
		need "clang-format-$major" >/dev/null || {
			echo "clang-format-$major not on PATH; the Format Check job runs it in CI"
			return 0
		}
		;;
	"actionlint" | "ruff" | "shellcheck")
		need "$1" || return 0
		;;
	"interop tests")
		python3 -c 'import pytest' 2>/dev/null || { echo "pytest not installed (pip install pytest)"; return 0; }
		;;
	"Remote tests")
		local node_version
		node_version=$(node -p 'process.versions.node' 2>/dev/null) || node_version=""
		if ! printf '%s\n' 24.9.0 "$node_version" | sort -V -C 2>/dev/null; then
			echo "Node 24.9+ needed (jest require(esm); CI uses 24), found '${node_version:-none}'"
			return 0
		fi
		[[ -d Remote/tests/node_modules ]] || { echo "run 'npm ci' in Remote/tests first"; return 0; }
		;;
	esac
	return 1
}

results=() failed=0
for i in "${!names[@]}"; do
	name="${names[$i]}"
	if [[ -z "${cmds[$i]}" ]]; then
		results+=("SKIP  $name: ${reasons[$i]}")
		continue
	fi
	if reason=$(missing_tool "$name"); then
		results+=("SKIP  $name: $reason")
		continue
	fi
	echo "== $name: ${cmds[$i]}"
	if run_check "$name"; then
		results+=("PASS  $name")
	else
		results+=("FAIL  $name")
		failed=1
	fi
done
results+=(${selftest_skips[@]+"${selftest_skips[@]}"})

echo
echo "Summary (base ${base:0:12}, ${#changed[@]} changed paths):"
printf '  %s\n' "${results[@]}"
echo "Windows builds, EnvyTests and CodeQL/Sonar run in CI only; a Linux pass does not cover them."
exit "$failed"
