#!/usr/bin/env bash
# Classify pull-request paths into CI buckets and change risk.
#
# Exposes consumed GitHub Actions flags through $GITHUB_OUTPUT, including
# advisory risk_level=low|normal|high (LOW / MEDIUM / HIGH). Risk is derived
# only from changed paths: PR title, body, and labels cannot lower it.
# Uncertainty (unclassified paths) raises one level. risk_level is advisory
# and does not gate Windows Release jobs or required merge contexts.
#
# Draft without stage:live-test may defer Windows builds; Ready and
# stage:live-test always run real x64 + Win32 Release + EnvyTests
# (including docs-only).
#
# Always-on on every PR (not gated here): CodeQL c-cpp / javascript-typescript /
# python / actions, plus Format Check. C# CodeQL is deferred in cheap Draft and
# runs in live-test/Ready (see codeql-csharp.yml) — do not list it as always-on.
# Keeping these outside classify-changes avoids Code Scanning "configuration not
# found" and false-green format when the classifier fails.
# Required merge contexts must always be emitted by workflows. Do not skip
# entire workflows with path filters when a context is required.
#
# Optional:
#   CLASSIFY_FILES          newline-separated path list (skips GitHub API)
#   CLASSIFY_PR_FILES_JSON  GitHub pull-files JSON array (expands filename and
#                           previous_filename; skips live API). For self-tests.
#   CLASSIFY_EVENT          override github.event_name (default: $EVENT_NAME)
#
# Intentionally ignored for risk (evasion must not work):
#   CLASSIFY_PR_TITLE, CLASSIFY_PR_BODY, CLASSIFY_PR_LABELS, and any
#   title/body/label inputs — classification is file-path only.
#
# Renames: both the destination (.filename) and the source
# (.previous_filename) are classified. GitHub's Diff Entry schema does not
# require previous_filename even when status is renamed/copied; if that
# metadata is missing, risk_level is forced advisory HIGH (fail closed).
# CLASSIFY_FILES path lists have no status field and cannot detect this.
set -euo pipefail

EVENT_NAME="${CLASSIFY_EVENT:-${EVENT_NAME:-${GITHUB_EVENT_NAME:-}}}"

# Expand a GitHub "list pull request files" JSON array into path lines.
# Includes previous_filename when present so renames cannot drop HIGH risk.
paths_from_pr_files_json() {
	jq -r '.[] | .filename // empty, (.previous_filename // empty)' | awk 'NF > 0'
}

# True when any renamed/copied entry lacks a non-empty previous_filename.
# OpenAPI marks previous_filename optional; live Envy samples include it, but
# the local JSON selftest path can still feed incomplete metadata.
has_incomplete_rename_metadata() {
	jq -e '
		[.[] | select(
			(.status == "renamed" or .status == "copied") and
			((.previous_filename // "") | length) == 0
		)] | length > 0
	' >/dev/null 2>&1
}

# Allowlisted keys/values only. Never write raw path names or free-form PR
# text into $GITHUB_OUTPUT (injection / workflow-command risks).
write_out() {
	local key="$1"
	local value="$2"
	case "$key" in
	cpp | build | remote | csharp | dependencies | docs | workflow | docs_only | \
	run_remote_js | run_dep_review | run_docs_check | risk_level) ;;
	*)
		echo "::error::classify-changes: refusing unknown GITHUB_OUTPUT key"
		exit 1
		;;
	esac
	case "$value" in
	true | false | low | normal | high) ;;
	*)
		echo "::error::classify-changes: refusing unsafe GITHUB_OUTPUT value"
		exit 1
		;;
	esac
	printf '%s=%s\n' "$key" "$value"
	if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
		# Delimiter form avoids newline / command-injection footguns if a
		# future value ever expands beyond the allowlist above.
		local delim
		delim="CLASSIFY_${key}_EOF"
		{
			printf '%s<<%s\n' "$key" "$delim"
			printf '%s\n' "$value"
			printf '%s\n' "$delim"
		} >>"$GITHUB_OUTPUT"
	fi
}

emit_all() {
	local value="$1"
	write_out cpp "$value"
	write_out build "$value"
	write_out remote "$value"
	write_out csharp "$value"
	write_out dependencies "$value"
	write_out docs "$value"
	write_out workflow "$value"
	write_out docs_only "false"
	write_out run_remote_js "$value"
	write_out run_dep_review "$value"
	write_out run_docs_check "$value"
	write_out risk_level "high"
}

if [[ "$EVENT_NAME" != "pull_request" ]]; then
	echo "Event '$EVENT_NAME' is not a pull_request; requesting full validation."
	emit_all true
	exit 0
fi

files=""
risk_incomplete_rename=false
if [[ -n "${CLASSIFY_PR_FILES_JSON:-}" ]]; then
	files="$(printf '%s' "$CLASSIFY_PR_FILES_JSON" | paths_from_pr_files_json)"
	if printf '%s' "$CLASSIFY_PR_FILES_JSON" | has_incomplete_rename_metadata; then
		risk_incomplete_rename=true
	fi
elif [[ -n "${CLASSIFY_FILES:-}" ]]; then
	files="$CLASSIFY_FILES"
else
	if [[ -z "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]]; then
		echo "::error::GH_TOKEN is required to list pull request files."
		exit 1
	fi
	repo="${GITHUB_REPOSITORY:?}"
	pr="${PR_NUMBER:-${GITHUB_PR_NUMBER:-}}"
	if [[ -z "$pr" ]]; then
		echo "::error::PR number is missing."
		exit 1
	fi
	# Per-page jq: stream paths, and separately detect incomplete rename/copy rows.
	files="$(gh api --paginate "repos/${repo}/pulls/${pr}/files" --jq '.[] | .filename, (.previous_filename // empty)' | awk 'NF > 0')"
	if [[ -n "$(gh api --paginate "repos/${repo}/pulls/${pr}/files" --jq '.[] | select((.status == "renamed" or .status == "copied") and ((.previous_filename // "") | length) == 0) | .filename' | awk 'NF > 0' | head -n 1)" ]]; then
		risk_incomplete_rename=true
	fi
fi

if [[ -z "${files//[$'\t\r\n ']/}" ]]; then
	echo "No files listed; treating as docs-only."
	write_out cpp false
	write_out build false
	write_out remote false
	write_out csharp false
	write_out dependencies false
	write_out docs true
	write_out workflow false
	write_out docs_only true
	write_out run_remote_js false
	write_out run_dep_review false
	write_out run_docs_check true
	write_out risk_level low
	exit 0
fi

cpp=false
build=false
remote=false
csharp=false
dependencies=false
docs=false
workflow=false
other=false
risk_high=false
risk_low_only=true
risk_uncertain=false

force_remote=false
force_dep_review=false
force_all_pr=false

match_prefix() {
	local path="$1"
	local prefix="$2"
	[[ "$path" == "$prefix"* ]]
}

is_high_risk_path() {
	local f="$1"
	case "$f" in
	AGENTS.md | MODERNIZATION.md | vcpkg.json | vcpkg-configuration.json)
		return 0
		;;
	.github/settings.yml | .github/CODEOWNERS | .github/dependabot.yml)
		return 0
		;;
	.github/copilot-instructions.md | .github/pull_request_template.md)
		return 0
		;;
	esac
	# Gate scripts, Actions composites, rulesets, skills, and workflows define
	# merge/CI policy; treat the whole trees as privileged (HIGH).
	if match_prefix "$f" ".github/scripts/" || \
	   match_prefix "$f" ".github/actions/" || \
	   match_prefix "$f" ".github/rulesets/" || \
	   match_prefix "$f" ".github/skills/" || \
	   match_prefix "$f" ".github/workflows/" || \
	   match_prefix "$f" "Installer/"; then
		return 0
	fi
	# Network parsers, P2P protocols, crypto/auth, ownership/memory helpers,
	# update/privacy surfaces, transfer engines, Remote API.
	case "$f" in
	*Packet*.cpp | *Packet*.h | *PacketLength*.h | \
	*SecureRandom* | *RemotePassword* | *CryptLayer* | *Crypt*.cpp | *Crypt*.h | \
	*UrlPolicy* | *Handshake* | *LockOrder*)
		return 0
		;;
	esac
	if match_prefix "$f" "Remote/" || \
	   match_prefix "$f" "HashLib/" || \
	   match_prefix "$f" "Services/" || \
	   match_prefix "$f" "Unpacker/"; then
		return 0
	fi
	# Archive plugins and native builder plugins that unpack untrusted bytes.
	case "$f" in
	Plugins/ZIPBuilder/* | Plugins/RARBuilder/* | Plugins/7ZipBuilder/* | \
	Plugins/RatDVDPlugin/* | Plugins/GFLImageServices/* | Plugins/GFLLibraryBuilder/*)
		return 0
		;;
	esac
	# Protocol / neighbour / QRP / GGEP / version-update / buffer ownership /
	# library storage / transfer ownership engines.
	if match_prefix "$f" "Envy/ED" || \
	   match_prefix "$f" "Envy/Kad" || \
	   match_prefix "$f" "Envy/Kademlia" || \
	   match_prefix "$f" "Envy/BT" || \
	   match_prefix "$f" "Envy/DC" || \
	   match_prefix "$f" "Envy/G1" || \
	   match_prefix "$f" "Envy/G2" || \
	   match_prefix "$f" "Envy/Datagram" || \
	   match_prefix "$f" "Envy/Neighbour" || \
	   match_prefix "$f" "Envy/QueryHash" || \
	   match_prefix "$f" "Envy/GGEP" || \
	   match_prefix "$f" "Envy/VersionChecker" || \
	   match_prefix "$f" "Envy/DownloadTransfer" || \
	   match_prefix "$f" "Envy/UploadTransfer" || \
	   match_prefix "$f" "Envy/Transfer" || \
	   match_prefix "$f" "Envy/Library" || \
	   match_prefix "$f" "Envy/SharedFile" || \
	   match_prefix "$f" "Envy/Buffer." || \
	   match_prefix "$f" "Envy/HttpRequest." || \
	   match_prefix "$f" "Envy/CryptoProvider." || \
	   match_prefix "$f" "Envy/HostBrowser." || \
	   match_prefix "$f" "Envy/HashDatabase." || \
	   match_prefix "$f" "Envy/AICHManager." || \
	   match_prefix "$f" "Envy/DownloadWithTiger." || \
	   match_prefix "$f" "Envy/Hashes." || \
	   match_prefix "$f" "Envy/Hashes/"; then
		return 0
	fi
	return 1
}

is_low_risk_path() {
	local f="$1"
	case "$f" in
	*.md | *.markdown | *.rst | LICENSE | COPYING | ReadMe.txt | README* | \
	.gitignore | .gitattributes | .editorconfig | CHANGELOG.md)
		return 0
		;;
	esac
	if match_prefix "$f" "docs/" || \
	   match_prefix "$f" "Templates/" || \
	   match_prefix "$f" ".github/ISSUE_TEMPLATE/" || \
	   match_prefix "$f" "tools/interop/" || \
	   match_prefix "$f" ".cursor/" || \
	   match_prefix "$f" ".continue/" || \
	   [[ "$f" == .github/*.md ]]; then
		return 0
	fi
	if match_prefix "$f" "Languages/" && ! match_prefix "$f" "Languages/Tools/SkinUpdater/"; then
		return 0
	fi
	return 1
}

while IFS= read -r f; do
	[[ -z "$f" ]] && continue
	f="${f//\\//}"

	if is_high_risk_path "$f"; then
		risk_high=true
		risk_low_only=false
	fi
	if ! is_low_risk_path "$f"; then
		risk_low_only=false
	fi

	classified=false

	if match_prefix "$f" "tools/crash-probe/"; then
		classified=true
		continue
	fi

	case "$f" in
	.github/workflows/build.yml | \
	.github/workflows/release.yml | \
	.github/workflows/copilot-setup-steps.yml | \
	.github/actions/windows-msbuild/*)
		workflow=true
		build=true
		classified=true
		;;
	.github/workflows/codeql.yml | .github/codeql/*)
		workflow=true
		classified=true
		;;
	.github/workflows/codeql-csharp.yml)
		workflow=true
		csharp=true
		classified=true
		;;
	.github/workflows/code-quality.yml)
		workflow=true
		force_remote=true
		classified=true
		;;
	.github/workflows/format-check.yml | .clang-format | .clang-format-ignore | \
	.github/scripts/format-check.sh)
		workflow=true
		classified=true
		;;
	.github/workflows/dependency-review.yml | .github/dependabot.yml)
		workflow=true
		dependencies=true
		force_dep_review=true
		classified=true
		;;
	.github/workflows/security.yml)
		workflow=true
		classified=true
		;;
	.github/workflows/clang-tidy.yml | .clang-tidy)
		workflow=true
		classified=true
		;;
	.github/workflows/classify-changes.yml | \
	.github/workflows/pr-phase.yml | \
	.github/scripts/classify-changes.sh | \
	.github/scripts/audit-ruleset.py | \
	.github/scripts/pr-phase.py | \
	.github/rulesets/*)
		# Phase/classifier/ruleset changes can suppress Remote JS or dep-review
		# lanes unless force_all_pr turns those checks back on.
		workflow=true
		force_all_pr=true
		csharp=true
		classified=true
		;;
	.github/workflows/* | .github/actions/* | .github/scripts/* | \
	.github/settings.yml | .github/labeler.yml | .github/CODEOWNERS)
		workflow=true
		classified=true
		;;
	esac

	case "$f" in
	vcpkg.json)
		dependencies=true
		build=true
		force_dep_review=true
		classified=true
		;;
	Remote/tests/package.json | Remote/tests/package-lock.json)
		dependencies=true
		force_dep_review=true
		classified=true
		;;
	*/package.json | */package-lock.json | */yarn.lock | */pnpm-lock.yaml | \
	package.json | package-lock.json)
		dependencies=true
		force_dep_review=true
		classified=true
		;;
	esac

	if match_prefix "$f" "Remote/"; then
		remote=true
		classified=true
	fi

	if match_prefix "$f" "Languages/Tools/SkinUpdater/" || [[ "$f" == *.cs || "$f" == *.csproj ]]; then
		csharp=true
		classified=true
	fi

	case "$f" in
	*.cpp | *.cxx | *.cc | *.c | *.h | *.hpp | *.hh | *.idl | *.rc | *.def)
		cpp=true
		classified=true
		;;
	*.vcxproj | *.vcxproj.filters | *.props | *.targets | CMakeLists.txt | CMakePresets.json)
		build=true
		cpp=true
		classified=true
		;;
	*.sln)
		if [[ "$f" == *SkinUpdater* ]]; then
			csharp=true
		else
			build=true
			cpp=true
		fi
		classified=true
		;;
	esac

	if match_prefix "$f" "Envy/" || \
	   match_prefix "$f" "TorrentEnvy/" || \
	   match_prefix "$f" "HashLib/" || \
	   match_prefix "$f" "tests/" || \
	   match_prefix "$f" "Plugins/" || \
	   match_prefix "$f" "Services/" || \
	   match_prefix "$f" "Unpacker/" || \
	   match_prefix "$f" "SkinBuilder/" || \
	   match_prefix "$f" "Installer/" || \
	   match_prefix "$f" "Visual Studio/" || \
	   match_prefix "$f" "cmake/"; then
		cpp=true
		build=true
		classified=true
	fi

	case "$f" in
	*.md | *.markdown | *.rst | LICENSE | COPYING | ReadMe.txt | README* | \
	.gitignore | .gitattributes | .editorconfig)
		docs=true
		classified=true
		;;
	esac
	if match_prefix "$f" "docs/" || \
	   match_prefix "$f" "Templates/" || \
	   match_prefix "$f" ".github/ISSUE_TEMPLATE/" || \
	   match_prefix "$f" "tools/interop/" || \
	   [[ "$f" == .github/*.md ]]; then
		docs=true
		classified=true
	fi

	if match_prefix "$f" "Languages/" && ! match_prefix "$f" "Languages/Tools/SkinUpdater/"; then
		docs=true
		classified=true
	fi

	if [[ "$classified" == false ]]; then
		other=true
		# Known-low trees (for example .cursor/) may have no CI lane.
		# Do not treat those as uncertain; only unknown paths raise risk.
		if ! is_low_risk_path "$f"; then
			risk_uncertain=true
			risk_low_only=false
		fi
	fi
done <<<"$files"

if [[ "$force_all_pr" == true ]]; then
	force_dep_review=true
	force_remote=true
fi

run_remote_js=false
run_dep_review=false
run_docs_check=false

if [[ "$force_remote" == true ]]; then
	run_remote_js=true
fi
if [[ "$remote" == true || "$force_remote" == true ]]; then
	run_remote_js=true
fi
if [[ "$dependencies" == true || "$force_dep_review" == true ]]; then
	run_dep_review=true
fi
if [[ "$docs" == true ]]; then
	run_docs_check=true
fi

docs_only=false
if [[ "$cpp" == false && "$build" == false && "$remote" == false && \
      "$csharp" == false && "$dependencies" == false && "$workflow" == false && \
      "$other" == false && "$docs" == true && "$risk_high" == false ]]; then
	docs_only=true
	run_remote_js=false
	run_dep_review=false
fi

# Incomplete rename/copy metadata cannot prove the source path; fail closed.
if [[ "$risk_incomplete_rename" == true ]]; then
	risk_high=true
	risk_low_only=false
fi

# Base tier from paths only (title/body/labels never consulted).
risk_level=normal
if [[ "$risk_high" == true ]]; then
	risk_level=high
elif [[ "$risk_low_only" == true ]]; then
	risk_level=low
fi

# Uncertainty rounds up one level: low→normal, normal→high (high stays high).
if [[ "$risk_uncertain" == true ]]; then
	case "$risk_level" in
	low) risk_level=normal ;;
	normal) risk_level=high ;;
	esac
fi

# High-risk governance still requires maintainer review. Ready/live-test
# Windows builds are gated by PR draft/label in build.yml, not here.
# risk_level remains advisory-compatible: workflows must not fail the job
# solely because risk_level=high unless a separate, reviewed policy lands.

echo "Changed files:"
echo "$files"
echo "cpp=$cpp build=$build remote=$remote csharp=$csharp dependencies=$dependencies docs=$docs workflow=$workflow other=$other docs_only=$docs_only risk_level=$risk_level"

write_out cpp "$cpp"
write_out build "$build"
write_out remote "$remote"
write_out csharp "$csharp"
write_out dependencies "$dependencies"
write_out docs "$docs"
write_out workflow "$workflow"
write_out docs_only "$docs_only"
write_out run_remote_js "$run_remote_js"
write_out run_dep_review "$run_dep_review"
write_out run_docs_check "$run_docs_check"
write_out risk_level "$risk_level"
