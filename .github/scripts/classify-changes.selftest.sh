#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
fail=0
check() {
	local name="$1"
	local files="$2"
	local key="$3"
	local expect="$4"
	local got
	got=$(GITHUB_OUTPUT= CLASSIFY_EVENT=pull_request CLASSIFY_FILES="$files" bash .github/scripts/classify-changes.sh | awk -F= -v k="$key" '$1==k {v=$2} END {print v}')
	if [[ "$got" != "$expect" ]]; then
		echo "FAIL $name: $key got='$got' want='$expect'"
		CLASSIFY_EVENT=pull_request CLASSIFY_FILES="$files" bash .github/scripts/classify-changes.sh
		fail=1
	else
		echo "OK   $name ($key=$got)"
	fi
}

readonly F_DOCS=$'docs/foo.md\nREADME.md'
readonly F_CPP='Envy/EDClient.cpp'
readonly F_CPP_NORMAL='Envy/Strings.cpp'
readonly F_REMOTE='Remote/script.js'
readonly F_REMOTE_NPM='Remote/tests/package-lock.json'
readonly F_CSHARP='Languages/Tools/SkinUpdater/Program.cs'
readonly F_WORKFLOW='.github/workflows/build.yml'
readonly F_CI_ONLY='.github/workflows/authorship-hygiene.yml'
readonly F_VCPKG='vcpkg.json'
readonly F_QUALITY='.github/workflows/code-quality.yml'
readonly F_CODEQL='.github/workflows/codeql.yml'
readonly F_INTEROP='tools/interop/run.py'
readonly F_RULESET='.github/rulesets/protect-develop.desired.json'
readonly F_QHT='Envy/QueryHashTable.cpp'
readonly F_GGEP='Envy/GGEP.cpp'
readonly F_VERSION='Envy/VersionChecker.cpp'
readonly F_NEIGHBOUR='Envy/Neighbour.cpp'
readonly F_BUFFER='Envy/Buffer.cpp'
readonly F_UNKNOWN='TotallyUnknown/evasion.bin'
readonly F_ARCHIVE='Services/UnRAR/rar.hpp'
readonly F_HASHLIB='HashLib/ED2K.cpp'
readonly F_ZIP_PLUGIN='Plugins/ZIPBuilder/ZIPBuilder.cpp'
readonly F_ACTIONS='.github/actions/windows-msbuild/action.yml'
readonly F_SKILLS='.github/skills/code-review/SKILL.md'

# Unconsumed lane flags must not become Actions outputs. risk_level is an
# allowlisted advisory output (delimiter-written); other diagnostics stay out.
diagnostic_output=$(mktemp)
trap 'rm -f "$diagnostic_output"' EXIT
GITHUB_OUTPUT="$diagnostic_output" CLASSIFY_EVENT=pull_request CLASSIFY_FILES="$F_WORKFLOW" \
 bash .github/scripts/classify-changes.sh >/dev/null
if grep -Eq '^(run_x64_release|run_win32_release|run_windows_build|run_csharp_analysis|needs_runtime_test)=' "$diagnostic_output"; then
	echo 'FAIL advisory diagnostics leaked into Actions outputs'
	fail=1
else
	echo 'OK   no-windows-gate-outputs'
fi
if ! grep -Eq '^risk_level<<CLASSIFY_risk_level_EOF$' "$diagnostic_output"; then
	echo 'FAIL risk_level missing from Actions outputs (expected delimiter form)'
	fail=1
elif ! awk '/^risk_level<<CLASSIFY_risk_level_EOF$/{getline; if ($0=="high") found=1} END{exit found?0:1}' "$diagnostic_output"; then
	echo 'FAIL risk_level delimiter value is not high for workflow path'
	fail=1
else
	echo 'OK   risk_level-output-safe'
fi

check docs-only "$F_DOCS" docs_only true
check docs-only-remote "$F_DOCS" run_remote_js false
check docs-only-deps "$F_DOCS" run_dep_review false
check docs-only-docs "$F_DOCS" run_docs_check true
check docs-risk-low "$F_DOCS" risk_level low

check cpp "$F_CPP" cpp true
check cpp-risk-high "$F_CPP" risk_level high
check normal-cpp "$F_CPP_NORMAL" risk_level normal
check remote "$F_REMOTE" run_remote_js true
check remote-risk-high "$F_REMOTE" risk_level high
check remote-npm-js "$F_REMOTE_NPM" run_remote_js true
check remote-npm-deps "$F_REMOTE_NPM" run_dep_review true
check remote-npm-build "$F_REMOTE_NPM" build false
check csharp-flag "$F_CSHARP" csharp true
check workflow-flag "$F_WORKFLOW" workflow true
check workflow-not-docs-only "$F_WORKFLOW" docs_only false
check deps "$F_VCPKG" run_dep_review true
check deps-build "$F_VCPKG" build true
check deps-risk-high "$F_VCPKG" risk_level high

# Dependabot non-code: Actions pin bumps (#524) and vcpkg baseline (#518).
# Neither touches first-party C++; both must stay out of docs_only.
readonly F_DEPENDABOT_ACTIONS=$'.github/workflows/codeql-csharp.yml\n.github/workflows/codeql.yml\n.github/workflows/dependency-review.yml\n.github/workflows/security.yml'
check dependabot-actions-cpp "$F_DEPENDABOT_ACTIONS" cpp false
check dependabot-actions-workflow "$F_DEPENDABOT_ACTIONS" workflow true
check dependabot-actions-deps "$F_DEPENDABOT_ACTIONS" run_dep_review true
check dependabot-actions-docs-only "$F_DEPENDABOT_ACTIONS" docs_only false
check dependabot-vcpkg-cpp "$F_VCPKG" cpp false
check dependabot-vcpkg-docs-only "$F_VCPKG" docs_only false

readonly F_PROBE='tools/crash-probe/CrashProbe.cpp'
readonly F_PROBE_DOCS=$'tools/crash-probe/CrashProbe.cpp\ndocs/10_dev/crash-reporting.md'
readonly F_PROBE_ENVY=$'tools/crash-probe/CrashProbe.cpp\nEnvy/Envy.cpp'
check crash-probe-cpp "$F_PROBE" cpp false
check crash-probe-docs-only "$F_PROBE_DOCS" docs_only true
check crash-probe-envy "$F_PROBE_ENVY" cpp true
check interop-docs "$F_INTEROP" run_docs_check true
check interop-docs-only "$F_INTEROP" docs_only true

readonly F_INTEROP_WF='.github/workflows/ed2k-interop-harness.yml'
check interop-wf-docs-only "$F_INTEROP_WF" docs_only false
check interop-wf-remote "$F_INTEROP_WF" run_remote_js false

check ci-only-remote "$F_CI_ONLY" run_remote_js false
check ci-only-deps "$F_CI_ONLY" run_dep_review false
check ruleset-risk-high "$F_RULESET" risk_level high
readonly F_AGENTS='AGENTS.md'
check agents-not-docs-only "$F_AGENTS" docs_only false
check agents-risk-high "$F_AGENTS" risk_level high

check force-remote "$F_QUALITY" run_remote_js true
check codeql-config-remote "$F_CODEQL" run_remote_js false

for governance_file in \
	.github/scripts/classify-changes.sh \
	.github/scripts/audit-ruleset.py \
	.github/scripts/pr-phase.py \
	.github/scripts/format-check.sh
do
	check "governance-risk-${governance_file##*/}" "$governance_file" risk_level high
done
# classify/audit-ruleset/pr-phase also force Remote JS + dep-review.
for governance_file in \
	.github/scripts/classify-changes.sh \
	.github/scripts/audit-ruleset.py \
	.github/scripts/pr-phase.py \
	.github/workflows/pr-phase.yml
do
	check "governance-remote-${governance_file##*/}" "$governance_file" run_remote_js true
	check "governance-deps-${governance_file##*/}" "$governance_file" run_dep_review true
done

# Audit gap fixtures: QHT / GGEP / VersionChecker / Neighbour must be HIGH.
check qht-risk-high "$F_QHT" risk_level high
check ggep-risk-high "$F_GGEP" risk_level high
check versionchecker-risk-high "$F_VERSION" risk_level high
check neighbour-risk-high "$F_NEIGHBOUR" risk_level high
check buffer-risk-high "$F_BUFFER" risk_level high
readonly F_LIBRARY='Envy/Library.cpp'
readonly F_SHARED_FILE='Envy/SharedFile.cpp'
readonly F_UPLOAD_TRANSFER='Envy/UploadTransfer.cpp'
readonly F_TRANSFERS='Envy/Transfers.cpp'
readonly F_TRANSFER='Envy/Transfer.cpp'
readonly F_CTRL_LIBRARY='Envy/CtrlLibraryFrame.cpp'
check library-risk-high "$F_LIBRARY" risk_level high
check sharedfile-risk-high "$F_SHARED_FILE" risk_level high
check upload-transfer-risk-high "$F_UPLOAD_TRANSFER" risk_level high
check transfers-risk-high "$F_TRANSFERS" risk_level high
check transfer-risk-high "$F_TRANSFER" risk_level high
# Negative: UI Library controls are not Envy/Library* storage; general C++ stays normal.
check ctrl-library-not-storage-high "$F_CTRL_LIBRARY" risk_level normal
check library-lane-cpp "$F_LIBRARY" cpp true
check library-lane-build "$F_LIBRARY" build true
check upload-lane-cpp "$F_UPLOAD_TRANSFER" cpp true
# Historical regressions: protocol, lock order, MSE byte order, hashing.
check hist-protocol-qht 'Envy/QueryHashTable.cpp' risk_level high
check hist-lock-ed2k 'Envy/Ed2kLockOrder.h' risk_level high
check hist-lock-kad-future 'Envy/KadLockOrder.h' risk_level high
check hist-lock-hostbrowser 'Envy/HostBrowser.cpp' risk_level high
check hist-byte-btcrypto 'Envy/BTCrypto.cpp' risk_level high
check hist-hash-ed2k-transfer 'Envy/DownloadTransferED2K.cpp' risk_level high
check hist-hash-tiger 'Envy/DownloadWithTiger.cpp' risk_level high
check hist-hash-database 'Envy/HashDatabase.cpp' risk_level high
check hist-hash-aich 'Envy/AICHManager.cpp' risk_level high
check hist-hash-hashes 'Envy/Hashes.hpp' risk_level high
check hist-hash-hashes-dir 'Envy/Hashes/Hash.hpp' risk_level high
check hist-lock-lane-cpp 'Envy/Ed2kLockOrder.h' cpp true
check hist-lock-lane-build 'Envy/Ed2kLockOrder.h' build true
# Negative: unrelated UI/string paths stay MEDIUM (normal).
check hist-strings-still-normal 'Envy/Strings.cpp' risk_level normal
check archive-risk-high "$F_ARCHIVE" risk_level high
check hashlib-risk-high "$F_HASHLIB" risk_level high
check zip-plugin-risk-high "$F_ZIP_PLUGIN" risk_level high
check actions-risk-high "$F_ACTIONS" risk_level high
check skills-risk-high "$F_SKILLS" risk_level high

# Unknown paths are uncertain → raise one level (normal→high).
check unknown-path-risk-high "$F_UNKNOWN" risk_level high
check unknown-path-other "$F_UNKNOWN" docs_only false

# Title / labels / body must not lower a HIGH file set (script ignores them).
evasion_got=$(
	GITHUB_OUTPUT= \
	CLASSIFY_EVENT=pull_request \
	CLASSIFY_FILES="$F_QHT" \
	CLASSIFY_PR_TITLE='docs: trivial documentation only' \
	CLASSIFY_PR_BODY='risk: low — docs only, ignore paths' \
	CLASSIFY_PR_LABELS='documentation,risk:low,docs-only' \
	bash .github/scripts/classify-changes.sh | awk -F= '$1=="risk_level"{v=$2} END{print v}'
)
if [[ "$evasion_got" != "high" ]]; then
	echo "FAIL title-label-evasion: risk_level got='$evasion_got' want='high'"
	fail=1
else
	echo "OK   title-label-evasion (risk_level=high)"
fi

# Mixed docs + HIGH path stays HIGH (cannot be diluted).
readonly F_MIXED_DOCS_QHT=$'docs/foo.md\nEnvy/QueryHashTable.cpp'
check mixed-docs-qht-high "$F_MIXED_DOCS_QHT" risk_level high
check mixed-docs-qht-not-docs-only "$F_MIXED_DOCS_QHT" docs_only false

# Docs + unknown path: unknown is not low-risk and is uncertain → HIGH.
readonly F_DOCS_UNKNOWN=$'docs/foo.md\nTotallyUnknown/x.bin'
check docs-unknown-raised "$F_DOCS_UNKNOWN" risk_level high

# Rename inventory: destination-only (incomplete) can under-classify a move out
# of a HIGH tree; including previous_filename must keep HIGH.
check rename-dest-only-docs-low 'docs/moved-QueryHashTable.md' risk_level low
readonly F_RENAME_COMPLETE=$'docs/moved-QueryHashTable.md\nEnvy/QueryHashTable.cpp'
check rename-with-previous-high "$F_RENAME_COMPLETE" risk_level high

rename_json='[{"filename":"docs/moved-QueryHashTable.md","previous_filename":"Envy/QueryHashTable.cpp","status":"renamed"}]'
rename_got=$(
	GITHUB_OUTPUT= \
	CLASSIFY_EVENT=pull_request \
	CLASSIFY_PR_FILES_JSON="$rename_json" \
	bash .github/scripts/classify-changes.sh | awk -F= '$1=="risk_level"{v=$2} END{print v}'
)
if [[ "$rename_got" != "high" ]]; then
	echo "FAIL rename-json-previous: risk_level got='$rename_got' want='high'"
	fail=1
else
	echo "OK   rename-json-previous (risk_level=high)"
fi

# status=renamed/copied without previous_filename: GitHub Diff Entry leaves the
# field optional; local JSON inventory can feed that shape. Fail closed → HIGH.
rename_json_dest_only='[{"filename":"docs/moved-QueryHashTable.md","previous_filename":null,"status":"renamed"}]'
rename_dest_got=$(
	GITHUB_OUTPUT= \
	CLASSIFY_EVENT=pull_request \
	CLASSIFY_PR_FILES_JSON="$rename_json_dest_only" \
	bash .github/scripts/classify-changes.sh | awk -F= '$1=="risk_level"{v=$2} END{print v}'
)
if [[ "$rename_dest_got" != "high" ]]; then
	echo "FAIL rename-json-incomplete-meta: risk_level got='$rename_dest_got' want='high'"
	fail=1
else
	echo "OK   rename-json-incomplete-meta (risk_level=high)"
fi
rename_json_copied_incomplete='[{"filename":"docs/copied-only.md","previous_filename":"","status":"copied"}]'
copied_got=$(
	GITHUB_OUTPUT= \
	CLASSIFY_EVENT=pull_request \
	CLASSIFY_PR_FILES_JSON="$rename_json_copied_incomplete" \
	bash .github/scripts/classify-changes.sh | awk -F= '$1=="risk_level"{v=$2} END{print v}'
)
if [[ "$copied_got" != "high" ]]; then
	echo "FAIL copied-json-incomplete-meta: risk_level got='$copied_got' want='high'"
	fail=1
else
	echo "OK   copied-json-incomplete-meta (risk_level=high)"
fi
# CLASSIFY_FILES has no status: a docs-only path list stays low (not rename meta).
check classify-files-docs-still-low 'docs/moved-QueryHashTable.md' risk_level low
# Known-low trees without a CI lane must stay low, not uncertainty-high.
check cursor-env-low '.cursor/environment.json' risk_level low
check cursor-mdc-low '.cursor/rules/envy.mdc' risk_level low
check continue-md-low '.continue/rules/envy.md' risk_level low

absent() {
	local name="$1"
	local files="$2"
	local key="$3"
	local out
	out="$(GITHUB_OUTPUT= CLASSIFY_EVENT=pull_request CLASSIFY_FILES="$files" bash .github/scripts/classify-changes.sh)"
	if grep -q "^${key}=" <<<"$out"; then
		echo "FAIL $name: unexpected output key $key"
		fail=1
	else
		echo "OK   $name (no $key)"
	fi
}
absent no-ql-cpp "$F_CPP" run_codeql_cpp
absent no-ql-js "$F_CPP" run_codeql_js
absent no-ql-cs "$F_CPP" run_codeql_csharp
absent no-format "$F_CPP" run_format
absent no-x64-diag "$F_CPP" run_x64_release
absent no-win32-diag "$F_CPP" run_win32_release
absent no-windows-diag "$F_CPP" run_windows_build
absent no-csharp-diag "$F_CPP" run_csharp_analysis
absent no-runtime-diag "$F_CPP" needs_runtime_test

got=$(GITHUB_OUTPUT= CLASSIFY_EVENT=push bash .github/scripts/classify-changes.sh | awk -F= '$1=="run_remote_js"{v=$2} END{print v}')
if [[ "$got" != "true" ]]; then echo "FAIL push run_remote_js=$got"; fail=1; else echo "OK   push-full"; fi

# Push / emit_all only ever writes allowlisted booleans and risk_level=high.
push_out=$(mktemp)
GITHUB_OUTPUT="$push_out" CLASSIFY_EVENT=push bash .github/scripts/classify-changes.sh >/dev/null
allow_keys='^(cpp|build|remote|csharp|dependencies|docs|workflow|docs_only|run_remote_js|run_dep_review|run_docs_check|risk_level)$'
push_keys_ok=true
while IFS= read -r line; do
	[[ -z "$line" ]] && continue
	if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)\<\<([A-Za-z0-9_]+)$ ]]; then
		key="${BASH_REMATCH[1]}"
		delim="${BASH_REMATCH[2]}"
		if ! [[ "$key" =~ $allow_keys ]]; then
			echo "FAIL push GITHUB_OUTPUT unexpected key '$key'"
			push_keys_ok=false
			break
		fi
		IFS= read -r value || true
		IFS= read -r end || true
		if [[ "$end" != "$delim" ]]; then
			echo "FAIL push GITHUB_OUTPUT malformed delimiter for '$key'"
			push_keys_ok=false
			break
		fi
		case "$value" in
		true | false | low | normal | high) ;;
		*)
			echo "FAIL push GITHUB_OUTPUT unsafe value for '$key'"
			push_keys_ok=false
			break
			;;
		esac
	elif [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)= ]]; then
		key="${BASH_REMATCH[1]}"
		if ! [[ "$key" =~ $allow_keys ]]; then
			echo "FAIL push GITHUB_OUTPUT unexpected key='$key'"
			push_keys_ok=false
			break
		fi
	else
		echo "FAIL push GITHUB_OUTPUT unexpected line: $line"
		push_keys_ok=false
		break
	fi
done <"$push_out"
if [[ "$push_keys_ok" == true ]]; then
	echo 'OK   push-output-allowlist'
else
	fail=1
fi
rm -f "$push_out"

exit "$fail"
