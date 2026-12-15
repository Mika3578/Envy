#!/usr/bin/env bash
# Build and run the MFC-free EnvyTests modules under AddressSanitizer and
# UndefinedBehaviorSanitizer on Linux. Advisory signal only: it does not
# validate the Windows/MFC build, and it does not replace EnvyTests on
# Windows. Every module must be listed explicitly; a missing file fails the run.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"

# Explicit list: only sources that compile without windows.h or MFC.
modules=(
  tests/test_main.cpp
  tests/test_kad_nodes_dat.cpp
  tests/test_kad_opcodes.cpp
  tests/modules/test_ed2k_hashset_policy.cpp
  tests/modules/test_bitprints_url_policy.cpp
)

for f in "${modules[@]}"; do
  [[ -f "$f" ]] || { echo "::error::missing test source: $f" >&2; exit 1; }
done

out_dir="${RUNNER_TEMP:-/tmp}/envy-nonmfc-sanitized"
mkdir -p "$out_dir"
bin="$out_dir/EnvyTestsNonMfc"

g++ -std=c++20 -g -O1 \
  -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
  -Wall -Wextra -Werror \
  -Itests -IEnvy -IHashLib \
  "${modules[@]}" -o "$bin"

# Run and keep the real exit status (no pipe that hides it).
set +e
"$bin" > "$out_dir/run.log" 2>&1
status=$?
set -e
cat "$out_dir/run.log"
if [[ $status -ne 0 ]]; then
  echo "::error::sanitized non-MFC tests failed with exit code $status" >&2
  exit "$status"
fi
echo "Sanitized non-MFC tests passed (ASan + UBSan)."
