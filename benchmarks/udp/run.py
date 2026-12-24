# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a standalone optimized benchmark from a Visual Studio developer shell."""
import argparse
import csv
import io
import os
import statistics
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / ".local" / "udp-runs" / os.environ["VSCMD_ARG_TGT_ARCH"]


def build():
    OUT.mkdir(parents=True, exist_ok=True)
    source = (ROOT / "Envy/Datagrams.cpp").read_bytes()
    signature = b"void CDatagrams::OnRun()"
    if source.count(signature) != 1:
        raise RuntimeError("Review the receive loop extraction")
    body = source.split(signature)[1].split(b"\n}", 1)[0].strip()
    if not body.endswith(b"Measure();"):
        raise RuntimeError("Unexpected end of receive pass")
    (OUT / "baseline.inc").write_bytes(b"void OnRun()\n" + body + b"\n}\n")
    subprocess.run(["cl", "/nologo", "/std:c++20", "/EHsc", "/O2", "/DNDEBUG",
                    "/W4", "/WX", "/I.", str(HERE / "receive.cpp"), "ws2_32.lib"],
                   check=True, cwd=OUT)
    return OUT / "receive.exe"


def run(exe, phase):
    text = subprocess.check_output([exe, phase], text=True, timeout=180)
    (OUT / (phase + ".csv")).write_text(text, encoding="ascii")
    rows = list(csv.DictReader(io.StringIO(text)))
    for row in rows:
        for key in row.keys() - {"policy"}:
            row[key] = int(row[key])
        row["rate"] = row["consumed"] * 1e9 / row["receive_ns"]
        row["cpu"] = row["cpu_ns"] * 100 / row["elapsed_ns"]
    policies = ["drain"] if phase == "baseline" else ["drain", "fixed", "rotate"]
    expected = {(seed, policy) for seed in range(747, 752) for policy in policies}
    if len(rows) != len(expected) or {(r["seed"], r["policy"]) for r in rows} != expected:
        raise RuntimeError("Incomplete or duplicate trial")
    for row in rows:
        if row["missing"] or row["sparse_missing"] or row["filtered"] != row["sent"] // 4:
            raise RuntimeError("Incomplete replay, inspect the CSV before comparing timings")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measure", action="store_true")
    args = parser.parse_args()
    exe = build()
    subprocess.run([exe], check=True, timeout=10)
    print("Deterministic receive tests passed", flush=True)
    if not args.measure:
        return

    if os.environ["VSCMD_ARG_TGT_ARCH"] != "x64":
        parser.error("Use an x64 developer shell for measurements")
    baseline = run(exe, "baseline")
    thresholds = {}
    for key in ("rate", "cpu", "hold99", "search99", "worst_ns"):
        values = [r[key] for r in baseline]
        median = statistics.median(values)
        thresholds[key] = max(0.05, max(abs(v / median - 1) for v in values))
    print("Baseline relative tolerances", thresholds, flush=True)
    paired = run(exe, "paired")
    for policy in ("drain", "fixed", "rotate"):
        rows = [r for r in paired if r["policy"] == policy]
        print(policy, {key: round(statistics.median(r[key] for r in rows), 2)
                       for key in rows[0] if key not in ("seed", "policy")})
        if policy == "drain":
            controls = {r["seed"]: r for r in rows}
            continue
        if any(r["sent"] != controls[r["seed"]]["sent"] for r in rows):
            raise RuntimeError("Paired workloads differ")
        print("Paired changes", {key: round(statistics.median(
            r[key] / controls[r["seed"]][key] - 1 for r in rows), 4) for key in thresholds})


if __name__ == "__main__":
    main()
