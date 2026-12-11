#!/usr/bin/env bash
# Regression tests for run-local-checks.sh check selection. Uses --plan only:
# running the checks here would run this self-test again.
set -euo pipefail
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
runner=.github/scripts/run-local-checks.sh
fails=0

plan() { # plan PATH...: prints the plan for those changed paths
	printf '%s\n' "$@" > "$tmp/files"
	bash "$runner" --plan --files-from "$tmp/files"
}

expect() { # expect LABEL OUTPUT WANT_REGEX... (a leading ! means must not match)
	local label="$1" out="$2" want
	shift 2
	for want in "$@"; do
		if [[ "$want" == '!'* ]]; then
			if grep -Eq -- "${want#!}" <<<"$out"; then
				echo "FAIL $label: unexpected /${want#!}/"; fails=$((fails + 1))
			fi
		elif ! grep -Eq -- "$want" <<<"$out"; then
			echo "FAIL $label: missing /$want/"; fails=$((fails + 1))
		fi
	done
}

expect_exit() { # expect_exit LABEL STATUS ARGS...
	local label="$1" want="$2" rc=0
	shift 2
	bash "$runner" "$@" >/dev/null 2>&1 || rc=$?
	if [[ "$rc" != "$want" ]]; then
		echo "FAIL $label: exit $rc, want $want"; fails=$((fails + 1))
	fi
}

always=('^run   whitespace$' '^run   agent config$' '^run   PR policy map$'
	'^run   Markdown links$' '^run   encoding$' '^run   attribution$'
	'^skip  PR policy: ')

out=$(plan docs/10_dev/build.md)
expect "docs only" "$out" "${always[@]}" '!format' '!actionlint' '!ruff' \
	'!shellcheck' '!self-tests' '!interop' '!Remote'

out=$(plan Envy/Network.cpp HashLib/Hash.inl)
expect "C++ source" "$out" '^run   format$' '!ruff' '!actionlint'
out=$(plan HashLib/Hash.inl)
expect "C++ inline header" "$out" '!format'

out=$(plan .github/workflows/build.yml)
if [[ -f .github/scripts/check-workflow-permissions.py ]]; then
	expect "workflow" "$out" '^run   actionlint$' '^run   workflow permissions$' '!format' '!self-tests'
else
	expect "workflow" "$out" '^run   actionlint$' '^skip  workflow permissions: checker is not on this revision$' '!format' '!self-tests'
fi

out=$(plan .github/scripts/check-pr-policy.py)
expect "policy script" "$out" '^run   ruff$' '^run   script self-tests$' '!shellcheck'

out=$(plan ruff.toml)
expect "ruff config" "$out" '^run   ruff$'

out=$(plan scripts/configure-git-noreply.sh Services/LibUTP/build.sh)
expect "shell" "$out" '^run   shellcheck$'
out=$(plan Services/LibUTP/build.sh)
expect "vendored shell" "$out" '!shellcheck'

out=$(plan tools/interop/envy_interop/golden.py)
expect "interop" "$out" '^run   interop tests$' '^run   ruff$'

out=$(plan Remote/tests/package.json)
expect "Remote" "$out" '^run   Remote tests$'
out=$(plan Remote/README.md)
expect "Remote docs" "$out" '!Remote tests'

printf '%s\n' docs/README.md > "$tmp/files"
printf 'body\n' > "$tmp/body.md"
out=$(bash "$runner" --plan --files-from "$tmp/files" --title "docs: x" --body-file "$tmp/body.md")
expect "PR text" "$out" '^run   PR policy$' '!^skip'

expect_exit "title without body" 2 --plan --files-from "$tmp/files" --title "docs: x"
expect_exit "files-from without plan" 2 --files-from "$tmp/files"
expect_exit "unknown argument" 2 --plan --bogus
expect_exit "base that is not a commit" 2 --plan --base no-such-rev-xyz
expect_exit "base that looks like an option" 2 --plan --base --output=/tmp/x

if [[ "$fails" -ne 0 ]]; then
	echo "run-local-checks.selftest: $fails failure(s)"
	exit 1
fi
echo "run-local-checks.selftest passed"
