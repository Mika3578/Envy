# ED2K/eMule Source Exchange Interoperability Notes

## Scope
This note documents current Envy behavior for Source Exchange v1/v2 packets and pragmatic compatibility expectations with eMule/aMule style peers.

## Packet Compatibility
- `OP_REQUESTSOURCES` (0x81) and `OP_ANSWERSOURCES` (0x82) remain supported. Envy advertises SX1 version 3. Outbound SX1 answers are encoded with the requesting peer's advertised SX1 version (`m_bEmSources`). Inbound SX1 answers are decoded with the sender's advertised SX1 version, matching aMule `AddClientSources`. HighID client IDs use hybrid form when that version is at least 3. LowID values stay unswapped. Record size stays 28 bytes with a user hash when the peer advertises SX1 version 2 or later (crypt options are SX2 version 4 only).
- `OP_REQUESTSOURCES2` (0x83) and `OP_ANSWERSOURCES2` (0x84) remain supported and preferred when peer capability negotiation reports SourceEx2 support (`nOpt2` bit 10).
- **Standalone SX2 request (eMule/aMule):** `<Version 1><Options 2><HASH 16>` (19 bytes). Not the legacy Envy hash+file-size encoding (22/26 bytes); that framing is **not supported** after this change — only SourceEx1 fallback remains for incompatible peers.
- **MULTIPACKET SX2 sub-opcode:** the enclosing multipacket already carries the file hash; the `0x83` sub-message adds only version + options (do not prepend another hash).
- **SX2 answer:** `<Version 1><HASH 16><Count 2>` then version-dependent records (v1 = 12 bytes; v2/v3 = 28 with GUID; v4 = 29 with crypt-options byte parsed but obfuscation not initiated by Envy).
- Source list entries remain IPv4: `<ClientID 4><Port 2><ServerIP 4><ServerPort 2>[GUID 16][CryptOptions 1]`.
- SX2 ClientID is ED2K `in_addr.s_addr` for answer versions 1 and 2, and hybrid (byte-swapped HighID) for versions 3 and 4. Receive converts hybrid back to `s_addr`. LowID values are not swapped on read. Legacy ED2K order inside version 3 or 4 answers is not accepted as an alternate encoding. After hybrid conversion of a version 3 or 4 answer, a HighID whose IPv4 last octet is `0` stays a direct source. Versions 1 and 2 carry ED2K `s_addr`, so the same `.0` HighID is numerically LowID on the wire and is stored as push-only. During Hello, an ID in the LowID range that matches the socket IPv4 is a .0 HighID. A server-assigned LowID can advertise a nonzero TCP port. The client retains the classification for file-status source admission, connection reuse and callbacks. Peer lookup without a user hash keeps a .0 HighID distinct from a numerically identical LowID, and scopes LowID matching to its server.
- After decode, ED2K HighID source addresses rejected by `CNetwork::IsReserved` are dropped at ingest and at `CEDClients::Connect` setup. That check always rejects multicast, Class E, and the fixed IANA prefixes; private ranges are rejected only when `IgnoreLocalIP` is set and LAN mode is off. `Ed2kSourceAddressPolicy.h` is the MFC-free filter used for ED2K routes and Kad source mapping. It also covers all three IPv4 documentation prefixes and the entire 198.18.0.0/15 benchmark range. LowID/push sources keep numeric client IDs and are not filtered as IPv4 reserved; their callback server address is reserved-checked separately. A reserved HighID in a server search or `FOUNDSOURCES` list is skipped; later entries in the same packet are kept. Server ClientIDs are ED2K `s_addr`, and LowID keeps the peer TCP port, so LowID classification uses `IsLowID` and does not require port 0. A HighID ending in `.0` is numerically LowID on that path and cannot be separated from a server LowID by the port. ClientID 0 remains in the search-hit list; `AddSourceInternal` still rejects a non-push source whose first address byte is 0.

## Defensive Parsing
- Source answer handlers now validate list body length against count and per-entry size before reading any source tuples.
- Malformed or truncated source packets are rejected through existing bad-packet handling/logging path.

## Current Limitation (Explicit)
- SourceEx and SourceEx2 source tuples are currently IPv4-only on-wire in Envy.
- No IPv6 source tuple encoding/decoding is currently implemented for Source Exchange packets.
- This is intentional for compatibility with the existing legacy ED2K/eMule tuple format and to avoid wire-format regressions in this incremental hardening pass.

Live Envy ↔ eMule Community / aMule Source Exchange behaviour is still **unverified**. Use the opt-in harness in `tools/interop/` (#160) to attach evidence. Specs first, then [eMule Community](https://github.com/irwir/eMule) / [aMule](https://github.com/amule-org/amule): `docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`.
