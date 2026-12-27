# ED2K LowID / C2C callback baseline (phase 1)

Status: **partial** — not complete firewalled / Buddy support.
Related: #87, #160.

## Classic server callback

Both single and concatenated UDP search and source replies must match the
cached IPv4 address and the classic UDP port (TCP + 4). Reject a mismatch
before looking up the search GUID, decoding results, marking UDP stable or
updating server health. The TCP port must be in the range 1 through 65531.
An accepted hit and LowID URL use that TCP port. The search GUID lookup
uses the UDP sender port. This checks endpoint consistency only. Alternate
obfuscated ports require separate negotiation and are outside this path.

Earlier saved sources may still name TCP + 4.
The callback gate accepts that legacy form, so two TCP endpoints four
ports apart on one address can still be ambiguous. No saved URL is rewritten.

### UDP result regression procedure

1. Seed a test server at 192.0.2.1, TCP 4661. Register a search on UDP
   4665. Deliver a single 0x99 search result and then two concatenated
   results for a LowID peer with ID 1234. Repeat with 0x9B source replies.
2. Check both receive handlers. The GUID lookup must use the actual UDP
   sender port. The hit identity and parsed LowID URL must name TCP 4661.
   A callback on the listening HighID client must use that server and send
   the target ID as four little-endian bytes. Repeat at TCP 65531 and UDP
   65535. Verify a HighID hit still resolves to its direct peer address.
3. Change the cached TCP port to 4665 before a reply from UDP 4665 arrives.
   Both the raw handler and the single-packet fallback must ignore that
   delayed reply. There must be no hit, ACK reset or server health update.
   Repeat with TCP 65532 and UDP 0. A reply from UDP 4669 can belong to
   the new server at TCP 4665.
4. Check an older URL naming port 4665 still reaches a server on 4661.
   Record the separate same-IP ambiguity if an alternate TCP server is
   four ports below the stored port. Do not treat it as a verified match.

### Existing flow

Envy already supports ED2K server-mediated LowID push:

1. LowID `CEDClient::Connect()` → `Neighbours.PushDonkey()` → `ED2K_C2S_CALLBACKREQUEST`
2. Server → `ED2K_S2C_CALLBACKREQUESTED` → `CEDNeighbour::OnCallbackRequested()`
3. `EDClients.PushTo()` sets `m_bCallbackRequested` → `OnRunEx` dials the HighID peer

This path is preserved. Phase 1 does **not** replace it.

## Phase-1 C2C opcodes

| Opcode | Wire | Runtime |
| --- | --- | --- |
| `PUBLICIP_REQ` (0x97) | empty | Answer with connected peer IPv4 (`PUBLICIP_ANSWER`) |
| `PUBLICIP_ANSWER` (0x98) | `<IPv4 4>` LE sockaddr dword | Accept only with outstanding query; optional `Network.AcquireLocalAddress` when public IP still 0 and not LowID-shaped |
| `CALLBACK` (0x99) | `<KadCheck 16><FileHash 16><IP 4><TCPPort 2>` (38 bytes) | Require Kad initialized + KadCheck XOR all-ones == own Kad ID; known file (library **or** any incomplete download via `FindByED2K` without shared-only); Security/Network endpoint checks; `EDClients.PushTo` once (consume guard cleared if PushTo fails so retries remain possible) |
| `REASKCALLBACKTCP` (0x9A) | Buddy reask relay | **Deferred** — needs Buddy; size-audited and ignored |

Helpers: `Envy/Ed2kLowIdCallback.h`. Tests: `tests/test_ed2k_lowid_callback_smoke.cpp`.

## Protocol evidence

- aMule `src/ClientTCPSocket.cpp` (`OP_PUBLICIP_*`, `OP_CALLBACK`, `OP_REASKCALLBACKTCP`)
- aMule `src/BaseClient.cpp` (`SendPublicIPRequest`, `ProcessPublicIPAnswer`)
- aMule `src/kademlia/net/KademliaUDPListener.cpp` (`ProcessCallbackRequest` builds OP_CALLBACK)
- eMule Community `ListenSocket.cpp` / `BaseClient.cpp` (same layouts)

Header comments that document `CALLBACK` as `<HASH><HASH><uint16>` are incomplete; live code uses 38 bytes including IP+port.

## Outbound PUBLICIP_REQ

Sent once after login when `Network.m_pHost` IPv4 is still 0 and the peer is eMule-capable — matching aMule “request when public IP unknown”, not after every Hello.

## Remaining (phase 2 / #160)

- Buddy selection and bond
- `REASKCALLBACKTCP` runtime
- `BUDDYPING` / `BUDDYPONG`
- `FWCHECKUDPREQ` / Kad firewall state
- Direct UDP callback
- Live HighID↔LowID interop scenarios via the opt-in harness (`tools/interop/`, #160) — PUBLICIP, server callback, Buddy CALLBACK (not required CI)

Do not claim complete LowID, firewalled, or eMule compatibility from this slice alone.
