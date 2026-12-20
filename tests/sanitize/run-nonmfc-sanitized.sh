#!/usr/bin/env bash
# Build and run the MFC-free EnvyTests modules under AddressSanitizer and
# UndefinedBehaviorSanitizer on Linux. Advisory signal only: it does not
# validate the Windows/MFC build, and it does not replace EnvyTests on
# Windows. Every module must be listed explicitly; a missing file fails the run.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"

# Explicit list: only sources that compile without windows.h or MFC under
# these exact flags. test_schema_icon_resources.cpp is excluded: with g++ -O1
# and ASan, -Werror fails on a maybe-uninitialized warning inside <functional>.
# The same file compiles at -O0. Not verified as a GCC false positive: it is
# unexplained, so it stays out until the cause is known. Add it back then.
modules=(
  tests/test_main.cpp
  tests/test_kad_nodes_dat.cpp
  tests/test_kad_opcodes.cpp
  tests/modules/test_ed2k_hashset_policy.cpp
  tests/modules/test_bitprints_url_policy.cpp
  tests/test_kad_hello.cpp
  tests/test_kad_search_source_request_smoke.cpp
  tests/test_bootstrap_catalog_smoke.cpp
  tests/test_bt_discovery_policy.cpp
  tests/test_bt_tracker_log_redaction_smoke.cpp
  tests/test_btinfo_piece_hash_smoke.cpp
  tests/test_dc_maxedout_queue_smoke.cpp
  tests/test_transfer_state_smoke.cpp
  tests/test_remote_base64_smoke.cpp
  tests/test_handshake_run_policy_smoke.cpp
  tests/test_ed2k_lock_order_smoke.cpp
  tests/test_envy_thread_policy_smoke.cpp
  tests/test_version_check_policy_smoke.cpp
  tests/test_adaptive_list_columns_smoke.cpp
  tests/test_albumfolder_mountcollection_smoke.cpp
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
