#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Install the pinned lint tools into <dir>/bin: actionlint and shellcheck from
# their official Linux x86_64 release archives (sha256-verified), ruff from
# PyPI with hashes (.github/lint.requirements.txt). One place for the pins,
# used by .github/workflows/repo-policy.yml and by local runs:
#
#   bash .github/scripts/install-lint-tools.sh "$HOME/.cache/envy-lint"
#   export PATH="$HOME/.cache/envy-lint/bin:$PATH"
#
# Tools only run in CI and on developer machines; none is linked into or
# shipped with Envy (shellcheck is GPL-3.0, actionlint and ruff are MIT).
set -euo pipefail

ACTIONLINT_VERSION="1.7.12"
# From the release's actionlint_1.7.12_checksums.txt.
ACTIONLINT_SHA256="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
SHELLCHECK_VERSION="0.11.0"
# The release publishes no checksum; this archive's shellcheck binary is
# byte-identical to the one in the hashed shellcheck-py 0.11.0.1 wheel.
SHELLCHECK_SHA256="8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198"

dest="${1:?usage: install-lint-tools.sh <dir>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
if [[ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]]; then
	echo "install-lint-tools: only Linux x86_64 is pinned (this is $(uname -s)-$(uname -m))." >&2
	exit 2
fi
mkdir -p "$dest/bin" "$dest/download"
# Absolute, so the ruff symlink below resolves from DIR/bin.
dest=$(cd "$dest" && pwd -P)

fetch() {
	local url="$1" sha="$2" out="$dest/download/${1##*/}"
	if [[ ! -f "$out" ]] || ! echo "$sha  $out" | sha256sum -c --status -; then
		curl -sSfL --proto '=https' --tlsv1.2 --retry 3 -o "$out" "$url"
	fi
	echo "$sha  $out" | sha256sum -c --quiet -
	printf '%s\n' "$out"
}

archive=$(fetch "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" \
	"$ACTIONLINT_SHA256")
tar -xzf "$archive" -C "$dest/bin" actionlint

archive=$(fetch "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" \
	"$SHELLCHECK_SHA256")
tar -xJf "$archive" -C "$dest/bin" --strip-components=1 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"

python3 -m venv "$dest/venv"
"$dest/venv/bin/python" -m pip install --quiet --disable-pip-version-check \
	--only-binary=:all: --require-hashes -r "$root/.github/lint.requirements.txt"
ln -sf "$dest/venv/bin/ruff" "$dest/bin/ruff"

"$dest/bin/actionlint" -version | head -n 1
"$dest/bin/shellcheck" --version | sed -n 2p
"$dest/bin/ruff" --version
