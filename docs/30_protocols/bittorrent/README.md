# BitTorrent Documentation

Status: active
Last updated: 2026-12-10
Scope: Envy BitTorrent notes. BEP 52 / v2 is partial. uTP is not wired.

**Specification first:** [BEP index](https://www.bittorrent.org/beps/bep_0000.html) (BEP 3, 5, 9, 10, 11, 14, 15, 27, 28, 29, 32, 52). Engine/API reference: [aria2-next](https://github.com/AnInsomniacy/aria2-next). See [REFERENCE_IMPLEMENTATIONS.md](../REFERENCE_IMPLEMENTATIONS.md). BitTorrent work is not deferred for ED2K.

## Start here
- [BitTorrent v2 plan](BITTORRENT_V2_PLAN.md) (planning; v2 wire not implemented)

## Implementation notes
- **MSE/PE:** `Envy/BTCrypto.h` (`CBTCrypto`, DH + RC4; engine bodies in `Envy/BTCrypto.inl`) is used by `CBTClient` for outgoing connections when `Settings.BitTorrent.Encryption` is non-zero. Handshake fields follow the [MSE specification](https://wiki.vuze.com/w/Message_Stream_Encryption) ("The entire handshake is in big-endian"): `crypto_provide` / `crypto_select` are 32-bit big-endian bitfields, e.g. RC4 and plaintext offered is `00 00 00 03`. The initiator resynchronises on `ENCRYPT(VC)` after at most 512 bytes of plaintext PadB (same bound as libtorrent `read_pe_syncvc`). `tests/modules/test_bt_mse_handshake.cpp` pins the DH public key, both crypto fields, and PadB lengths 0/1/511/512 (plus over-bound reject and split reads), as initiator and as responder, against vectors derived independently by `tests/bt_mse_reference_vectors.py`. Known gap: incoming MSE connections are not accepted (`CBTCrypto::AcceptHandshake` / `DetectMSE` have no caller, and `Envy/Handshake.cpp` only routes the plain BitTorrent header).
- **Private torrents (BEP-27):** `BTDiscoveryPolicy.h` (`BtAllowsPublicDiscovery` and related helpers) is the single gate. DHT search/announce, private-flag-first import with inactive rejected single trackers, PEX both ways, BEP-28 tracker exchange, Envy/Shareaza source exchange, BEP-14 LSD ingestion, cross-network searches/hits, magnet source hints, embedded DHT node seeding, deferred DHT peer-value ingestion (`CDHT::OnDhtValues`), and stale private-tracker announce replies are blocked for `private=1`. BEP-9 `ut_metadata` remains available so magnet peers that already reached a private swarm can still fetch metadata. Private multi-tracker failover drops the failed tracker's peer set; applying private metadata to an existing download drops pre-discovery peers and in-flight tracker state. Tracker URLs in logs are reduced to scheme and host (`Envy/BTTrackerLogRedaction.h`). Public torrents keep normal DHT/PEX/LSD behavior.
- Private torrents disconnect existing BitTorrent sockets when switching trackers, including those still open for uploads. They do not save peer addresses in resume data and discard cached sources from profiles written by older clients. They obtain fresh peers from the tracker after restart. A magnet without verified metadata has no authenticated `private` flag; this change does not prevent discovery for that magnet before metadata arrives. Import the original torrent file when the infohash itself must stay private.
- **v2:** `CBTInfo::IsBitTorrentV2()` currently returns false; `m_oBTHv2` remains commented (`Envy/BTInfo.h`).
- **uTP (BEP-29):** not implemented in Envy code (`Services/LibUTP` is unused).

## Related
- [Status](../../10_dev/status.md) · [Dev docs](../../10_dev/) · [Protocol index](../README.md)
