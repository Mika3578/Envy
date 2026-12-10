# BitTorrent Documentation

Status: active
Last updated: 2026-12-05
Scope: Envy BitTorrent notes. BEP 52 / v2 is partial. uTP is not wired.

**Specification first:** [BEP index](https://www.bittorrent.org/beps/bep_0000.html) (BEP 3, 5, 9, 10, 11, 14, 15, 27, 28, 29, 32, 52). Engine/API reference: [aria2-next](https://github.com/AnInsomniacy/aria2-next). See [REFERENCE_IMPLEMENTATIONS.md](../REFERENCE_IMPLEMENTATIONS.md). BitTorrent work is not deferred for ED2K.

## Start here
- [BitTorrent v2 plan](BITTORRENT_V2_PLAN.md) (planning; v2 wire not implemented)

## Implementation notes
- **MSE/PE (BEP-10):** `Envy/BTCrypto.h` (`CBTCrypto`, DH + RC4) integrated into `CBTClient`; setting `Settings.BitTorrent.Encryption`. Older “still TODO” wording was stale.
- **Private torrents (BEP-27):** `BTDiscoveryPolicy.h` (`BtAllowsPublicDiscovery` and related helpers) is the single gate. DHT search/announce, private-flag-first import with inactive rejected single trackers, PEX both ways, BEP-28 tracker exchange, Envy/Shareaza source exchange, BEP-14 LSD ingestion, cross-network searches/hits, magnet source hints, embedded DHT node seeding, deferred DHT peer-value ingestion (`CDHT::OnDhtValues`), and stale private-tracker announce replies are blocked for `private=1`. BEP-9 `ut_metadata` remains available so magnet peers that already reached a private swarm can still fetch metadata. Private multi-tracker failover drops the failed tracker's peer set; applying private metadata to an existing download drops pre-discovery peers and in-flight tracker state. Tracker URLs in logs are reduced to scheme and host (`Envy/BTTrackerLogRedaction.h`). Public torrents keep normal DHT/PEX/LSD behavior.
- Private torrents disconnect existing BitTorrent sockets when switching trackers, including those still open for uploads. They do not save peer addresses in resume data and discard cached sources from profiles written by older clients. They obtain fresh peers from the tracker after restart. A magnet without verified metadata has no authenticated `private` flag; this change does not prevent discovery for that magnet before metadata arrives. Import the original torrent file when the infohash itself must stay private.
- **v2:** `CBTInfo::IsBitTorrentV2()` currently returns false; `m_oBTHv2` remains commented (`Envy/BTInfo.h`).
- **uTP (BEP-29):** not implemented in Envy code (`Services/LibUTP` is unused).

## Related
- [Status](../../10_dev/status.md) · [Dev docs](../../10_dev/) · [Protocol index](../README.md)
