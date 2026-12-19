#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build and run the libFuzzer targets for ENVY's wire parsers on Linux (clang, ASan + UBSan).
#
# Usage: tests/fuzz/run-fuzzers.sh [seconds-per-target] [output-dir]
#   seconds-per-target  default 60
#   output-dir          default: a fresh temporary directory (build products and corpora)
#
# Advisory: this checks parser robustness on Linux only. It does not exercise MFC code and
# does not replace the Windows build or EnvyTests. libFuzzer writes every failure kind
# into the corpus directory: crash-*, timeout-*, oom-*, leak-* and slow-unit-*.

set -euo pipefail

SECONDS_PER_TARGET="${1:-60}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${2:-$(mktemp -d)}"
CXX="${CXX:-clang++-18}"

TARGETS=(fuzz_kad_hello fuzz_ed2k_sourceex2)

mkdir -p "$OUT"
status=0
for target in "${TARGETS[@]}"; do
	bin="$OUT/$target"
	corpus="$OUT/corpus-$target"
	mkdir -p "$corpus"
	"$CXX" -std=c++17 -g -O1 -Wall -Wextra -Werror \
		-I"$ROOT/tests/shim" \
		-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
		"$ROOT/tests/fuzz/$target.cpp" -o "$bin"
	echo "== $target: ${SECONDS_PER_TARGET}s"
	if ! "$bin" -max_total_time="$SECONDS_PER_TARGET" \
		-timeout=10 -rss_limit_mb=2048 -artifact_prefix="$corpus/" "$corpus" >"$OUT/$target.log" 2>&1; then
		tail -n 20 "$OUT/$target.log"
		echo "FAIL: $target (log: $OUT/$target.log, crash inputs: $corpus/)"
		status=1
	else
		tail -n 1 "$OUT/$target.log"
	fi
done
exit "$status"
