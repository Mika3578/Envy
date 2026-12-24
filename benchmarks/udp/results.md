# UDP receive results

20 December 2026, Windows x64, MSVC Release, Envy base `149e4192cb5dbd44216e96f628ff0194466e9cb4`. Both runs used `python benchmarks/udp/run.py --measure`. Run A overlapped other development work, including a Win32 test build. Run B repeated the measurement without a concurrent build. The deterministic checks also passed under Win32.

Each cell below summarizes five seeds. Latencies are medians of per-trial percentiles in microseconds. The sparse columns show the median and maximum of the five trial maxima. Rates use datagrams per second.

| Run | Policy | Hold p50 / p95 / p99 | Search p50 / p95 / p99 | Sparse median / max | Offered | Receive | CPU % | Passes | Missing |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| A | drain | 1983.0 / 3590.3 / 6035.0 | 1982.3 / 3589.8 / 6034.6 | 8320.7 / 14784.7 | 17401 | 117522 | 91.5 | 256 | 0 |
| A | fixed | 253.5 / 267.6 / 460.8 | 253.2 / 267.3 / 460.4 | 9215.2 / 30947.8 | 19029 | 129494 | 91.5 | 2110 | 0 |
| A | rotate | 253.9 / 283.8 / 701.8 | 253.6 / 283.4 / 701.4 | 2309.3 / 15362.0 | 17438 | 115881 | 88.6 | 2235 | 0 |
| B | drain | 2055.5 / 3590.1 / 5560.5 | 2055.1 / 3589.6 / 5560.1 | 8260.1 / 26197.8 | 17302 | 115646 | 90.7 | 256 | 0 |
| B | fixed | 254.5 / 311.7 / 685.1 | 254.2 / 310.8 / 684.6 | 8122.7 / 12420.4 | 16179 | 102130 | 88.9 | 2459 | 0 |
| B | rotate | 254.1 / 290.4 / 561.3 | 253.8 / 289.6 / 545.9 | 2827.5 / 5318.1 | 17836 | 114189 | 90.6 | 2286 | 0 |

## Paired changes

Tolerances come from the five initial drain trials in each run. Candidate values are median relative changes against the paired drain trials. Lower is preferable except for receive rate.

| Run | Policy | Receive rate | CPU | Hold p99 | Search p99 | Worst sparse delay |
|---|---|---:|---:|---:|---:|---:|
| A | Tolerance | 31.5% | 15.2% | 42.9% | 42.9% | 239.3% |
| A | fixed | -4.5% | -2.1% | -90.4% | -90.4% | 10.8% |
| A | rotate | -7.5% | -3.2% | -81.9% | -81.9% | -64.9% |
| B | Tolerance | 61.3% | 12.1% | 40.9% | 41.9% | 53.0% |
| B | fixed | 1.0% | 0.6% | -89.1% | -89.1% | -27.4% |
| B | rotate | -6.4% | -0.2% | -89.6% | -89.8% | -50.8% |

## Decision

Keep the production loop unchanged. Across 40 trials the harness received all 2,638,288 datagrams. Both caps reduced per-pass p99 time beyond the baseline spread. Under rotation the median paired change in the worst sparse delay was -64.9% in A and -50.8% in B. Neither cleared its precomputed tolerance. The single worst observation in A was higher with rotation than with drain. Receive throughput under rotation was lower in both paired comparisons, within wide baseline variation.

The fake clock demonstrates an ordering improvement under continuous replenishment. The loopback trials show a cost in extra passes. They cannot establish net benefit in a running client. Before changing the scheduler, measure actual lock contention and time between search passes under concurrent arrivals. Include the cost of waking the network thread, fragment expiry and protocol handling. Preserve the baseline if the improvement is not reproducible.

See [method and limitations](README.md) and [all 40 trials](trials.csv).
