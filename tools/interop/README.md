# ENVY ↔ eMule / aMule interoperability harness (issue #160)

Opt-in **live integration** infrastructure. It does **not** prove that ENVY is
fully interoperable with eMule Community or aMule, and it does **not** replace
the deterministic first-party tests tracked by [#91](https://github.com/Mika3578/Envy/issues/91).

This harness exists so [#160](https://github.com/Mika3578/Envy/issues/160),
[#86](https://github.com/Mika3578/Envy/issues/86), and
[#87](https://github.com/Mika3578/Envy/issues/87) can attach reproducible
evidence instead of opcode-presence claims.

**Status after this preparation PR:** live interoperability evidence is still
**pending a Windows operator run**. Cursor Cloud validates Python dry-run /
self-test only — never native `Envy.exe`.

**Required PR CI never launches eMule/aMule and never depends on the public
ED2K/Kad network.**

### MuleInfo evidence parser scope

The parser reads `<client version:u8><protocol version:u8><tag count:u32 LE>`
before classic tags. It requires a complete frame and every declared tag;
truncation and unconsumed bytes cannot be parse-clean evidence. Client version
and protocol version are reported separately. String values are not exported.

This inspector supports protocol version 1, at most 64 classic tags with
one-byte names, and INT32/STRING values. Unknown names with these encodings
are accepted. Other encodings and aMule's OSInfo protocol 0xFF are explicitly
outside this inspector's scope and rejected, not evidence of a production
client incompatibility. The 64-tag limit is a harness resource bound, not an
ED2K protocol limit.

Implementation comparison (source-derived synthetic tests, **not captures**):

- [eMule Community `88a8c8f2d782849642880ea616cdca60b01bd8c7`, BaseClient.cpp](https://github.com/irwir/eMule/blob/88a8c8f2d782849642880ea616cdca60b01bd8c7/BaseClient.cpp#L747):
  `SendMuleInfoPacket` / `ProcessMuleInfoPacket` write/read the two separate
  bytes, then the tag count.
- [aMule `a45dc3fb69104c48171fe16a00ece2f892a487eb`, src/BaseClient.cpp](https://github.com/amule-org/amule/blob/a45dc3fb69104c48171fe16a00ece2f892a487eb/src/BaseClient.cpp#L932):
  normal MuleInfo uses the same layout; OSInfo is a separate variant.
- Envy `e04231f6014e978d4942caf1a64c483c9bb385ed`,
  `Envy/EDClient.cpp::SendEmuleInfo` already emits both bytes. Production
  identity/version naming is tracked separately by #378 / PR #509.

The same focused harness change also closes the four evidence-integrity defects
tracked by #375: MuleInfo truncation, TCP capture ordering/retransmissions,
capture finalization order, and unknown capture usability. It also makes the two
known #410 tests independent of POSIX process launching and mixed host-platform
globals. These deterministic fixes do not supply the Windows run still required
by #410 or any live peer evidence required by #160.

## What this is / is not

| Class | Where | Required for unit tests / PR CI? |
| --- | --- | --- |
| Deterministic first-party tests | `tests/EnvyTests` + harness golden parse | Yes (EnvyTests on Windows; harness unit tests on Ubuntu) |
| Opt-in local integration | `--live` with isolated profiles | No |
| Public-network tests | scenarios marked `external` + `--allow-external-network` | No |
| Captured evidence | `--hello-capture` / `--packet-evidence` / `--ingest-hello` | No |

Do **not** patch ED2K/Kad production code to make a scenario PASS. Record FAIL
with artifacts and open/link a focused issue.

## Three orthogonal states

Every scenario and capability row tracks:

| Axis | Meaning |
| --- | --- |
| **production** | `implemented` / `partial` / `not_implemented` in ENVY source |
| **harness** | `automated` / `evidence_hooks` / `registered_only` / `not_applicable` |
| **evidence** | `verified` / `unverified` / `pending_operator` / `NOT_RUN` / `not_applicable` |

Evidence axis detail:

| Token | Meaning |
| --- | --- |
| `verified` | Live interop evidence attached for the named scope |
| `unverified` | Production/harness exist; live proof not demonstrated |
| `pending_operator` | Operator run is the next required step (pack/checklist ready) |
| `NOT_RUN` | Campaign/scenario was not executed (no attempt yet) |
| `not_applicable` | No live evidence is expected (e.g. production absent) |

Do not conflate axis tokens with scenario **results** (`PASS` / `FAIL` /
`SKIP` / `NOT_IMPLEMENTED`).

Examples:

- ED2K compressed upload — production **implemented** (#252), harness
  **evidence_hooks**, live evidence **unverified**.
- Buddy — production **not_implemented**, harness **registered_only**,
  evidence **not_applicable**.
- Operator campaign not started — evidence **NOT_RUN** (distinct from
  `pending_operator`, which means the run is queued/ready).

### Final run results

| Result | Meaning |
| --- | --- |
| `PASS` | Documented PASS criteria met (see `pass_criteria.py`) |
| `FAIL` | Evidence present and wrong, or honesty-table regression |
| `SKIP` | Gated (dry-run, missing binaries/tools, no evidence yet, external not opted in). **Not** “production missing”. |
| `NOT_IMPLEMENTED` | Production behavior genuinely absent (Buddy, UDP firewall, …) |

A process being alive is a PASS only for explicit startup scenarios. Protocol
scenarios require packet/log evidence.

## One command

From the repository root:

```bash
python3 tools/interop/run.py --dry-run
python3 tools/interop/run.py --dry-run --scenarios current
python3 tools/interop/run.py --self-test
```

Windows live helper (operator machine):

```powershell
.\tools\interop\windows\run-live.ps1 -EnvyExe "D:\Build\Envy.exe" -EmuleExe "C:\Program Files\eMule\emule.exe" -ReferenceVersion "0.70a" -Scenarios current
```

Manual GUI steps: [`OPERATOR_CHECKLIST.md`](./OPERATOR_CHECKLIST.md).

## Configuration

Priority: CLI > `ENVY_INTEROP_*` environment variables > JSON `--config`.

| Setting | CLI | Environment |
| --- | --- | --- |
| ENVY executable | `--envy-exe` | `ENVY_INTEROP_ENVY_EXE` |
| eMule executable | `--emule-exe` | `ENVY_INTEROP_EMULE_EXE` |
| aMule / amuled | `--amule-exe` | `ENVY_INTEROP_AMULE_EXE` |
| Working directory | `--work-dir` | `ENVY_INTEROP_WORK_DIR` |
| Artifact directory | `--artifact-dir` | `ENVY_INTEROP_ARTIFACT_DIR` |
| ENVY TCP port | `--envy-tcp-port` | `ENVY_INTEROP_ENVY_TCP_PORT` |
| Reference TCP port | `--reference-tcp-port` | `ENVY_INTEROP_REFERENCE_TCP_PORT` |
| Packet evidence dump | `--packet-evidence` | `ENVY_INTEROP_PACKET_EVIDENCE` |
| Hello capture | `--hello-capture` | `ENVY_INTEROP_HELLO_CAPTURE` |
| Timeouts | `--startup-timeout-sec` / … | matching `ENVY_INTEROP_*` |
| Scenario list | `--scenarios` | `ENVY_INTEROP_SCENARIOS` |
| External network | `--allow-external-network` | `ENVY_INTEROP_ALLOW_EXTERNAL_NETWORK` |
| Optional pcap | `--enable-pcap` | `ENVY_INTEROP_ENABLE_PCAP` |
| Pcap interface | (env only) | `ENVY_INTEROP_PCAP_IFACE` |

See `config.example.json`. No developer machine paths are hard-coded.
Process arguments are a list (`shell=False`); spaces and Unicode in paths are
safe.

## Capability honesty (current `develop`)

Recalculated from production units (not opcode constants alone). The harness
**records** these facts; it does not change `SendHello`.

| Feature | Advertised | Production | Harness | Live evidence | Cite |
| --- | --- | --- | --- | --- | --- |
| AICH C2C | 0 | not implemented | n/a | n/a | `Ed2kAichAdvertisedVersion` |
| SecureIdent RSA | 0 | not implemented | n/a | n/a | #75 |
| CryptLayer TCP obfuscation | 0 | not implemented | n/a | n/a | #121 |
| Ext Multipacket | 0 | not implemented | n/a | n/a | #129 |
| Source Exchange v1/v2 | 2 / bit | implemented | evidence hooks | unverified | IPv4-only wire |
| Large files | 1 | implemented | evidence hooks | unverified | I64 parts |
| Compressed receive | nibble 1 | implemented | evidence hooks | unverified | inflate path |
| Compressed send | nibble 1 | **implemented** (#252) | evidence hooks | unverified | `Ed2kCompressedUpload.h` |
| PUBLICIP | — | partial (#255/#258) | evidence hooks | unverified | `Ed2kLowIdCallback.h` |
| C2C CALLBACK | — | partial (#255/#258) | evidence hooks | unverified | 38-byte layout |
| REASKCALLBACKTCP | — | not implemented | registered | n/a | needs Buddy |
| Kad source search | Hello nibble **0** | implemented (#261) | evidence hooks | unverified | app-trigger SearchSource |
| Kad SEARCH_RES → ED2K | 0 | implemented (#251) | evidence hooks | unverified | `KadSearchResDelivery` |
| Kad routing | 0 | implemented (#257) | evidence hooks | unverified | `KadRoutingTable` |
| Kad TCP firewall | 0 | partial (#256) | evidence hooks | unverified | `KadFirewallCheck` |
| Kad UDP firewall | 0 | not implemented | registered | n/a | |
| Buddy / FINDBUDDY | 0 | not implemented | registered | n/a | |
| Kad callback | 0 | not implemented | registered | n/a | |
| nodes.dat v1/v2/v3 | — | implemented (#254) | evidence hooks | local ≠ live | `KadNodesDat.h` |

Hello Kad nibble stays **0** until Buddy/UDP firewall and live interop are
verified. Do not change the advertised nibble from this harness.

## Scenario aliases

| Alias | Contents |
| --- | --- |
| `phase1` | Deterministic + baseline live hooks |
| `current` | phase1 + compression / LowID partial / Kad partial |
| `deferred` | Buddy / REASK / UDP firewall / Kad callback (production absent) |
| `all` | Everything |

## Optional packet capture

`--enable-pcap` uses `dumpcap`, `tshark`, or `tcpdump` when on `PATH`. Bounded
filters cover the configured ED2K **TCP** ports and the Kad **UDP** port
(default `4672`, override with `--kad-udp-port` / `ENVY_INTEROP_KAD_UDP_PORT`).
When capture stops, the runner first stops its owned capture process, then uses
`tshark` to validate and reassemble each unidirectional TCP stream from raw
32-bit sequence numbers. Exact retransmissions are deduplicated; gaps,
conflicting overlaps, missing sequence metadata and oversized windows fail
closed. SYN consumes one sequence number. Opposite directions are separated by
their endpoints even when both ports are equal, but endpoint addresses are not
exported. Validated streams are written as
`captures/evidence/from-pcap-tcp-<local-flow>-0000.bin`; UDP datagrams remain
independent `from-pcap-udp-<ordinal>.bin` files and are never joined. A UDP
datagram whose captured length differs from its UDP length fails closed.

Evidence parsing is anchored. A TCP stream is read frame by frame from its
first byte: packed (`0xD4`) frames are skipped by their size without
inflation and never count as evidence, and the first unknown header or
truncated frame ends the stream with a parse error. Streams that exhaust the
64-frame budget with trailing bytes also fail closed. A UDP file is one
datagram whose Kad header must start it; packed (`0xE5`) or obfuscated
datagrams yield no frames. Bytes inside a frame or datagram are therefore
never searched for embedded frames, so file data, compressed payloads and
random obfuscated traffic cannot produce PASS evidence.
The Hello, HelloAnswer, MuleInfo and capability-negotiation fallback parsers
use the same boundaries when extracting frame bytes for their reports.

Legacy per-packet extract filenames are inspected individually and are no
longer concatenated: their ordinal suffixes do not establish TCP sequence
continuity. Raw pcaps stay gitignored. Missing tools produce SKIP and never
trigger installation. The `optional_pcap` scenario passes only after the owned
process has stopped and independent `tshark` extraction has produced non-empty,
usable evidence. A non-empty file alone and an unknown usability state cannot
pass. Capture finalization stops the owned dumpcap/tshark writer and flushes
packets already buffered in the pcap before client teardown begins; packets
emitted after capture stop are intentionally outside this evidence window.

`--packet-evidence` accepts a hex/binary dump of ED2K **TCP** frames
(`0xE3`/`0xC5` sized headers) and Kad2 **UDP** datagrams (`0xE4` + opcode,
e.g. HELLO `0x11`/`0x19`, PING/PONG `0x60`/`0x61`, FIND_NODE `0x21`,
`SEARCH_SOURCE_REQ` 0x34 / `SEARCH_RES` 0x3B
(`<SenderID 16><TargetID 16><Count 2>` per production) / `FIREWALLED_*`).
Evidence JSON stores a fixed `source_name` (`packet-evidence.bin`) — never the
operator filename. Raw `.bin`/`.pcap` extracts stay out of `sanitized/`.
Observed public IPv4 values are never written into evidence JSON (presence
only). Fail closed on malformed frames (exact CALLBACK length, matching
COMPRESSEDPART payload size, Kad HELLO/PING/FIND_NODE minimum body shapes).
Kad hits overlapping a recognized ED2K TCP frame span are ignored. Opcode
presence alone cannot PASS transfer, callback consume, SEARCH_RES→ED2K
delivery, or firewall ACK/state scenarios — those stay SKIP until live
operator logs satisfy the documented criteria.

## Golden reference captures

Envy self-goldens are committed. eMule Community / aMule slots stay empty until
a reviewed Windows capture exists — **do not fabricate** captures in Cloud VMs.

Required metadata for every committed golden: reference client, exact version,
direction, opcode, capture date, normalization, provenance.

```bash
python3 tools/interop/run.py --ingest-hello dump.hex \
  --reference-client emule-community --reference-version 0.70a
```

## Artifacts

Each run writes `tools/interop/artifacts/run-<UTC>/` (gitignored):

- `run-summary.json` / `run-summary.md` — schema v2 with production/harness/
  evidence states, PASS criteria, binary identity, process exits
- `config.sanitized.json`, `versions.txt`, `binaries.json`
- `logs/`, `sanitized/logs/`, optional `captures/`, `evidence/`

## Privacy

Sanitize before attaching to GitHub. Redacts username / profile paths /
APPDATA / non-loopback IPs / private keys / password= token= style secrets.
Protocol fields needed for deterministic interop evidence are normalized
deliberately (see golden ingest), not blindly erased.

## CI

`python3 tools/interop/run.py --self-test` and `--dry-run` run on Documentation
Check when `tools/interop/` or docs change. They must not require Windows, ENVY,
eMule, aMule, Wireshark, or Internet P2P.

Opt-in `workflow_dispatch` job `ED2K interop harness` repeats self-test/dry-run
only and is **not** a required Protect develop check.

## Follow-up

- Live Windows evidence attachment → #160 (owner of Envy ↔ eMule/aMule proof)
- Protocol gaps → focused issues under #86 / #87 (not this harness PR)
- CryptLayer honesty → #121
- SecureIdent RSA → #75
- Deterministic parser seam → #91
