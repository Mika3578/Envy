# Kad2 SEARCH_RES wire fixtures

Independent bodies for `KADEMLIA2_SEARCH_RES` (after the Kad opcode byte).

## Provenance

These `*.bin` files are produced by running the encoder in this directory:

```text
python tests/fixtures/kad/search_res/encode_search_res.py
```

They are **executed reference-encoder** fixtures, not hand-copied documentation
hex and not live packet captures. `manifest.json` records SHA-256, size, and
whether `KadParseSearchResBody` is expected to accept the body.

## Wire layout (eMule / aMule)

```text
<SenderID 16><TargetID 16><Count 2 LE>
[ <AnswerID 16><TagCount 1><ED2K compact tags...> ] * Count
```

Compact name-ID tags use `type|0x80`, one-byte key, little-endian value.
Source identity keys used here: `0xFF` type, `0xFE` IP, `0xFD` TCP, `0xFC` UDP.

## Reference sources (read-only)

| Client | Commit | Notes |
| --- | --- | --- |
| emulebb | `9c319019` | SEARCH_RES publish / source tags |
| irwir/eMule | `88a8c8f` | compact `TAG_SOURCE*` name IDs |
| aMule | `46f0b12bd` | `Process2SearchResponse` / FileTags |

## Merge order with producer work

Consumer validation (#570) lands first. Producer framing (#608) rebases onto
that consumer so Envy↔Envy SEARCH_RES round-trips use the same body layout.
