# Protocol and security audit (portable-seam focus)

Status: active snapshot
Date: 2026-12-17 (Europe/Paris); rebased 2026-12-24 onto rewritten `develop`
Baseline: `origin/develop` @ `11c8ec5e`
Scope: Agent-3 depth pass for ENVY-009 — prioritize parser/framing hotspots that feed the EnvyCore strangler (#91), not a full interop claim.

Sources: `docs/10_dev/status.md`, `docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`, `Envy/PacketLengthValidate.h`, live open issues/PRs.

## Verdict

| Area | Product status | Seam readiness for EnvyCore | Top risk |
| --- | --- | --- | --- |
| ED2K TCP framing / Hello honesty | partial / live unverified (#160) | High — length predicates already pure in `PacketLengthValidate.h` | Under-length / overflow before body parse |
| Kad2 UDP handlers | partial / live unverified | Medium — SEARCH_RES / firewall parsers still MFC-adjacent | Unsolicited / truncated UDP |
| BitTorrent length-prefix | implemented v1; v2 partial | High — BT keep-alive / max length already centralized | Oversized length-prefix DoS |
| G1/G2 / GGEP | implemented; depth unverified | Medium — GGEP item limits exist; XML inflate caps exist | Nested GGEP / deflate zip-bomb |
| NMDC | implemented; ADC not implemented | Medium — DBCS/`\|` framing (Draft #727); hub URI (#573) | Terminator injection / scheme confusion |
| Remote / access lists | partial HTML Remote | Low for EnvyCore now | CIDR / cookie issues tracked in open PRs |

**First strangler (confirmed):** portable packet length / framing predicates (`envycore/packet_framing.hpp`) mirroring `PacketLengthValidate.h`, with MFC `BOOL` facade optional (`Envy/PacketFramingFacade.h`). Wire-format impact: none.

## Hotspots (ordered for #91)

1. **ED2K TCP header length** — `Ed2kTcpPacketLengthOk` before `nLength - 1` (`EDPacket.cpp`). Characterization covered in EnvyCoreTests.
2. **BT TCP length-prefix** — `BtPacketLengthOk` / keep-alive / 16 MiB cap (#81). Robustness fixtures under `tests/fixtures/corrupt_frames/`.
3. **G1 QueryHit `{deflate}` XML** — `G1QueryHitDeflateXmlLengthOk` / inflate max; keep in historical header until portable inflate boundary exists.
4. **Kad SEARCH_RES / FIREWALLED_*** — bounded parsers exist; do not relocate until TagList / Buddy slices stabilize (#513/#516).
5. **GGEP ReadInternal item limit** — leak/fix path tracked in open Draft #709; treat as Gnutella-specific after framing core.

## Security notes (parsers)

- Prefer fail-closed length checks before any decode or allocation.
- Do not advertise ED2K capabilities (SecureIdent, CryptLayer, AICH, Ext Multipacket) until wired and tested (`status.md`).
- Continuous fuzz/ASan for untrusted parsers remains open (#229); advisory sanitizer/fuzz PRs (#713/#718) must not be treated as product evidence.
- Vendored `Services/**` stay read-only (`AGENTS.md`); MiniUPnPc upgrade is a separate PR (#706).

## Explicit non-goals of this audit

- Live eMule/aMule/DC++/BitTorrent client interop claims (#160/#507/#508).
- Full SecureIdent RSA (#75/#539) or ADC hub protocol (#163).
- Migrating `Visual Studio/Envy.sln` to CMake.

## Next micro-task

Widen EnvyCore framing with G1 deflate-XML predicates (still no wire change), then optionally route one ED2K/BT call site through `PacketFramingFacade.h` once the Envy MSVC include path lists `EnvyCore/include`.
