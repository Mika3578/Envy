# Gnutella G1 / G2 capability matrix

Status: active  
Last updated: 2026-12-19  
Related: #162, #453/#581, #496/#643, #639, #647, #707, #81, #91, #457  
References: Gnutella 0.6 draft; gtk-gnutella (`devel` / `v1.3.2`); Shareaza-lineage G2; Envy code under `Envy/G1*`, `Envy/G2*`, `Envy/ShakeNeighbour.cpp`, `Envy/QueryHashTable.cpp`, `Envy/DownloadTransferHTTP.cpp`.

## Status legend

| Status | Meaning |
| --- | --- |
| Implemented and verified | Code path exists **and** has deterministic tests and/or recorded live evidence for that capability |
| Implemented but unverified | Code path exists; live/interop evidence missing or only connection-level smoke |
| Partially implemented | Subset wired, TODOs, or advertise/parse without full treatment |
| Experimental | Present but not production-ready; must not be advertised as complete |
| Not implemented | No usable production path |
| Intentionally unsupported | Explicitly deferred or out of scope for current Envy |
| Not applicable | Does not apply to that protocol |

Do **not** treat a successful neighbour connection as full protocol validation.

## Evidence anchors (2026-12-19)

| Evidence | Scope |
| --- | --- |
| Live 2026-10-11 (#162) | G1 ultrapeer links + keyword hits vs gtk-gnutella 1.3.1; G2 hub + QACK vs Shareaza 2.7.10.2; THEX speculative 400 → #453 |
| PR #581 / #453 | THEX: no speculative `/gnutella/thex/v1`; optional refusal keeps source; PeerXmlTests policy + EnvyTests classifier; launch smoke PASS; gtk THEX download **NOT_RUN**. Not on current `develop`. |
| PR #639 (on `develop`) | QRP RESET size bound (`QhtResetTableSizeBits`) + GGEP `Read` clamp; unit + launch smoke PASS |
| PR #647 (on `develop`) | QRP RESET validate-before-mutate (`ApplyReset` / `QhtApplyReset`); production EnvyTests on reject-path ownership |
| PR #643 / #496 | Hub dial budget + prefer known hubs; unit tests; live restart dial counts **NOT_RUN**. Not on current `develop`. |
| PR #707 (on `develop`) | G2 preview URL kept only when its host matches the hit IPv4; preview HTTP disables auto-redirects. Unit tests on the policy helper; live preview fetch **NOT_RUN**. |
| Parser hardening | Historical #72/#109/#393 and later GGEP/QRP bounds remain required baseline |

## Gnutella 1

| Capability | Negotiate | Emit | Receive | Parse | Treat | Errors | Tests / live | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Handshake 0.6 | yes | yes | yes | yes | yes | yes | live connection smoke 2026-10-11 | Implemented but unverified |
| Leaf / Ultrapeer | `X-Ultrapeer*` | yes | yes | yes | yes | NEEDAPEER / prune | live UP links; #496 dial | Implemented but unverified |
| Ping / Pong | — | yes | yes | yes | yes | TTL/hops | code path | Implemented but unverified |
| Query / QueryHit | — | yes | yes | yes | yes | malformed reject; preview URL host check (#707) | live keyword hits 2026-10-11 | Implemented but unverified |
| GGEP | handshake | yes | yes | yes | partial | bounds (#639) | EnvyTests / CodeQL area | Partially implemented |
| QRP | `X-Ultrapeer-Query-Routing` | yes | yes | yes | yes | RESET bound (#639, #647) | unit + production smoke | Implemented and verified (RESET size + reject-path #639/#647); routing quality unverified |
| Vendor Messages | handshake | yes | yes | yes | partial | length checks | code path | Partially implemented |
| Push | — | yes | yes | yes | yes | — | code path | Implemented but unverified |
| Push Proxy | headers / GGEP area | partial | partial | partial | partial | — | code path | Partially implemented |
| OOB | — | partial | partial | partial | partial | — | code / GUESS TODO markers | Partially implemented |
| Query Keys | G2 only (G1 TODO) | — | — | — | — | — | — | Partially implemented / G2 only; G1 not implemented |
| Compression | handshake | yes | yes | yes | yes | inflate caps (#81) | inflate smoke | Implemented but unverified |
| Alternative Locations | HTTP / Gnutella headers | yes | yes | yes | yes | — | code path | Implemented but unverified |
| Partial File Sharing | upload queues | yes | yes | yes | yes | — | code path | Implemented but unverified |
| PARQ | — | partial | partial | partial | partial | — | code path | Partially implemented |
| HTTP Range | transfers | yes | yes | yes | partial | suffix `bytes=-N` rejected | transfer stack | Partially implemented (no suffix ranges) |
| THEX | advertised `X-Thex-URI` / `X-TigerTree-Path`, else speculative `/gnutella/thex/v1` | yes | yes | yes | yes | THEX HTTP 400/404 removes source on current `develop`; keep-source policy is unmerged #581 | smoke; gtk download NOT_RUN | Partially implemented (speculative URI + drop-source on THEX 400/404); #581 advertised-only / keep-source is not on `develop` |
| Hash search | — | yes | yes | yes | yes | — | code path | Implemented but unverified |
| Keyword search | — | yes | yes | yes | yes | — | live hits 2026-10-11 | Implemented but unverified |
| Upload / download | HTTP | yes | yes | yes | yes | THEX 400/404 currently fails the source | smoke; full hash verify NOT_RUN both ways | Implemented but unverified |
| TLS | TODO only | no | no | no | no | — | commented `EnableTLS` | Not implemented |
| GUESS | header stub commented | no | no | no | no | — | — | Not implemented |
| Mojito DHT | — | no | no | no | no | — | — | Intentionally unsupported (until usefulness proven) |
| IPv6 | core #89 | — | — | — | — | — | — | Not implemented (common core first) |

## Gnutella2

| Capability | Negotiate | Emit | Receive | Parse | Treat | Errors | Tests / live | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Hub / Leaf | `X-Ultrapeer` / hub mode | yes | yes | yes | yes | prune / NEEDAPEER | live hub smoke 2026-10-11 | Implemented but unverified |
| PI / PO | — | yes | yes | yes | yes | LNI timeout close | code path | Implemented but unverified |
| LNI | — | yes | yes | yes | yes | missing LNI close | counters in `G2Neighbour` | Implemented but unverified |
| KHL | — | yes | yes | yes | yes | — | code path | Implemented but unverified |
| HAW | — | yes | yes | yes | yes | — | code path | Implemented but unverified |
| Q2 | — | yes | yes | yes | yes | — | live QACK 2026-10-11 | Implemented but unverified |
| QA | — | yes | yes | yes | yes | — | live QACK | Implemented but unverified |
| QH2 | — | yes | yes | yes | yes | XML budgets (#393); preview URL host check (#707) | parser tests; preview policy unit tests | Implemented but unverified |
| QKR / QKA | — | yes | yes | yes | yes | — | `OnQueryKeyReq/Ans` | Implemented but unverified |
| QHT | — | yes | yes | yes | yes | RESET bound (#639, #647) | unit + production smoke | Implemented and verified (RESET size + reject-path #639/#647) |
| PUSH | — | yes | yes | yes | yes | — | code path | Implemented but unverified |
| TCP / UDP routing | — | yes | yes | yes | yes | datagram path | code path | Implemented but unverified |
| SGP | — | partial | partial | partial | partial | — | code path | Partially implemented |
| UDP fragment / reassembly | — | yes | yes | yes | yes | bounds | code / tests area | Implemented but unverified |
| Search | — | yes | yes | yes | yes | — | live basic | Implemented but unverified |
| Download / upload | HTTP | yes | yes | yes | yes | THEX shared path | same as G1 THEX | Implemented but unverified |
| THEX | shared HTTP path | yes | yes | yes | yes | same as G1 (400/404 drops source here; #581 keep-source unmerged) | same as G1 | Partially implemented; #581 keep-source unverified here |
| TLS | — | no | no | no | no | — | — | Not implemented |
| IPv6 | #89 | — | — | — | — | — | — | Not implemented (common core first) |

## Open follow-ups

1. Controlled gtk-gnutella ↔ Envy file transfer + hash verify both directions (#162 / #453).
2. Controlled Shareaza-lineage ↔ Envy G2 transfer + hash verify.
3. Restart dial metrics for #496/#643 (attempts, distinct endpoints, accepted hubs, time to stable).
4. First-result latency instrumentation before changing search delays (#457).
5. Do not advertise TLS / GUESS / Mojito until wired + tested.

## Merge order (Gnutella slice)

#639 and #647 are already on `develop`. Remaining related code: **#581**, then **#643**, then this matrix, then measurement-only #457.
