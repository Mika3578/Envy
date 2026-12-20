# UDP receive scheduling experiment

This benchmark isolates how long a burst of UDP reads can delay the next task. It does not change Envy. The baseline uses the body of [CDatagrams::OnRun](../../Envy/Datagrams.cpp#L505-L525). In [the network loop](../../Envy/Network.cpp#L826-L878), the search pass follows that call under the same lock.

## Reproduce

From the repository root in an x64 Visual Studio developer shell with MSVC, Windows SDK and Python 3, run

```powershell
python benchmarks/udp/run.py --measure
```

For deterministic tests only, run `python benchmarks/udp/run.py` in either an x64 or x86 developer shell. The runner compiles with C++20, /O2, /DNDEBUG and /W4 /WX. Build products and the latest baseline.csv and paired.csv stay under `.local/udp-runs/<architecture>/`. The process binds only IPv4 loopback on ephemeral ports. No external runtime, public traffic or administrator privileges are required.

## Workload and controls

- **Drain** runs the current loop, including each final empty probe.
- **Fixed** checks a shared allowance before the next read after initial progress. Stop after 64 attempts or 250 microseconds, whichever comes first. The next pass starts at slot zero.
- **Rotate** uses the same limits and advances the first slot by one on each continuation. Both limits are experimental parameters. An in-progress read or preemption may carry a pass past the time limit.

The deterministic test replaces I/O with a one-tick-per-attempt clock. It covers idle exit, single and four-slot bursts, unavailable slots, filtered input, partial expiry, meter updates, both exact boundaries, reset and cancellation. A continuously replenished first queue supplies 1,024 packets. With a sparse packet ready on slot one, drain and fixed reach it at tick 1,026. Rotation reaches it at tick 65. The caller only resumes a capped pass and stops when drained. These are scheduling tests. The four slots model multicast configuration without joining a group.

Each timed trial preloads 256 bursts using a seeded sequence of 192–319 datagrams and one sparse datagram per burst on a second real socket. Each packet is 128 bytes. One in four is counted as filtered after consumption. The two remaining slots are unavailable. All policies replay seeds 747–751 with the first policy varying by seed. The preloaded backlog makes timing independent of sender pacing within a burst. It does not model concurrent producers, protocol parsing, real filter cost or lock contention.

Timing starts after acquiring an uncontended critical section. The search marker is immediately after the receive pass. Lock timing ends immediately after release. These two metrics therefore differ mostly by unlock overhead. The benchmark excludes other production tasks, including actual search and partial management. A capped pass releases the lock and immediately continues without simulating a scheduler wake-up. A shorter pass can mean many more passes per burst.

## Reading the CSV

Each row is one trial. The hold and search columns use nearest-rank percentiles in nanoseconds per pass. The worst sparse delay runs from the beginning of a burst's receive phase until the second socket delivers its packet. Attempts include empty and unavailable probes. Missing counts are sent minus consumed at trial end. They do not distinguish kernel loss from delayed delivery. The runner rejects incomplete comparisons.

- Receive datagrams/s = consumed × 1e9 / receive_ns. End-to-end offered datagrams/s = sent × 1e9 / elapsed_ns.
- CPU percentage = thread kernel plus user time / elapsed time × 100, including sends. Thread CPU time is coarse and excludes other threads.
- The initial five drain trials set each metric's relative tolerance to the larger of 5% and the greatest absolute deviation from its median divided by that median. Compare the median of five same-seed candidate/control ratios minus one with this tolerance. A noisy maximum can make this screen inconclusive. This is a descriptive check, not a significance test.
- Require zero missing datagrams and no throughput or CPU regression outside the tolerance. A production proposal would also need repeatable improvement in sparse delay, representative lock contention, real wake-ups and protocol validation.

See [recorded results](results.md) and [trial data](trials.csv).
