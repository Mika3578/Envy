# ED2K Documentation

Status: active
Last updated: 2026-09-11
Scope: Envy ED2K notes. Live status is `docs/10_dev/status.md`. RSA SecureIdent is not implemented.

**Specification first:** [aMule ED2K protocol wiki](https://wiki.amule.org/wiki/Ed2k_protocol), [ED2K links](https://wiki.amule.org/wiki/Ed2k_link), Kulbak & Bickson eMule/eDonkey notes. **Interop second:** [eMule Community](https://github.com/irwir/eMule) (P0 wire), [aMule](https://github.com/amule-org/amule) (P0 interop; `amule-project/amule` is legacy). Policy: [REFERENCE_IMPLEMENTATIONS.md](../REFERENCE_IMPLEMENTATIONS.md).

## Start here
- [Gap analysis](ED2K_KAD_GAP_ANALYSIS.md) (historical; see banner in that file) · [Search fixes](ED2K_SEARCH_FIXES.md)
- [Advanced features](ed2k-advanced-features.md) · [Protocol verification](ED2K_PROTOCOL_VERIFICATION.md) (historical; not live status)
- [Source Exchange notes](SOURCE_EXCHANGE_INTEROP_NOTES.md)
- [LowID / C2C callback baseline (phase 1)](ED2K_LOWID_CALLBACK_BASELINE.md) — partial; not Buddy/firewall complete
- [Live interop harness (#160)](../../../tools/interop/README.md) (opt-in; not a compatibility claim)

## TCP download file replies

The request phase accepts a file name (0x59) with the active hash and
a nonempty, length-prefixed name. A negative reply (0x48) must carry
exactly that hash during a file, hashset or queue request or while
queued. A delayed or unrelated reply must not remove a different source.

Files up to one part require no status request. Ignore an unsolicited
status for these files. For larger files, FILESTATUS (0x50) requires the active hash, a 16-bit count and exactly
one bit per announced part rounded up to whole bytes. Zero means the
complete file. A zero count permits either no payload or a single zero
byte as emitted by Envy, Shareaza and PeerProject for a library file.
Reject other padding. At exact multiples of 9,728,000 bytes, accept both the
data part count and the eMule count with an extra empty part. Read its
bit if present and never expose it as a range. With a nonzero count
and no available data parts, keep the source for a later request.

After a valid hashset is stored, the next request can close the transfer
if file preparation fails or no useful range remains. The handler must
return immediately in either case to avoid closing the same transfer twice.

For a regression check, request eight full parts and return counts 8
and 9 with one and two bitmap bytes respectively. Compare the ranges.
Repeat with a missing byte, a different file hash and a delayed negative
reply after switching downloads. No unrelated transfer should change.
For a file of 448 full parts plus seven bytes, mark only bit 448 and
check the seven-byte range above 4 GiB. Live interoperability is pending.

## Related
- [Status](../../10_dev/status.md) · [Dev docs](../../10_dev/) · [Protocol index](../README.md)
