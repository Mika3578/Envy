#!/usr/bin/env python3
# Independent Kad2 SEARCH_RES body encoder (eMule/aMule wire layout).
#
# Provenance: executed reference encoder — not a hand-copied hex dump from
# documentation alone. Tag layout matches eMule Community / aMule compact
# name-ID tags (type|0x80, one-byte key, LE value):
#   KADEMLIA2_SEARCH_RES body:
#     <SenderID 16><TargetID 16><Count 2 LE>
#     [ <AnswerID 16><TagCount 1><tags...> ] * Count
#
# Reference commits consulted while writing this encoder (source read only):
#   emulebb     9c319019 — Kademlia search response publish tags
#   irwir/eMule 88a8c8f  — TAG_SOURCE* name IDs / compact tags
#   aMule       46f0b12bd — Process2SearchResponse / FileTags
#
# Usage:
#   python encode_search_res.py              # write *.bin + manifest.json here
#   python encode_search_res.py --print-cpp  # emit C++ constexpr arrays to stdout
#
# SPDX-License-Identifier: AGPL-3.0-or-later

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

TAG_SOURCETYPE = 0xFF
TAG_SOURCEIP = 0xFE
TAG_SOURCEPORT = 0xFD
TAG_SOURCEUPORT = 0xFC

ED2K_TAG_INT = 0x03
ED2K_TAG_UINT16 = 0x08
ED2K_TAG_UINT8 = 0x09

SOURCE_TYPE_HIGHID = 1

KAD_ID_SIZE = 16


def id_bytes(fill: int) -> bytes:
    return bytes([fill & 0xFF]) * KAD_ID_SIZE


def compact_int_tag(tag_type: int, key: int, value: int) -> bytes:
    out = bytes([(0x80 | tag_type) & 0xFF, key & 0xFF])
    if tag_type == ED2K_TAG_UINT8:
        return out + bytes([value & 0xFF])
    if tag_type == ED2K_TAG_UINT16:
        return out + struct.pack("<H", value & 0xFFFF)
    if tag_type == ED2K_TAG_INT:
        return out + struct.pack("<I", value & 0xFFFFFFFF)
    raise ValueError(f"unsupported compact tag type {tag_type:#x}")


def highid_entry(
    answer_fill: int,
    ip: int,
    tcp_port: int,
    udp_port: int | None = None,
    *,
    unknown_optional: bool = False,
) -> bytes:
    tags = [
        compact_int_tag(ED2K_TAG_UINT8, TAG_SOURCETYPE, SOURCE_TYPE_HIGHID),
        compact_int_tag(ED2K_TAG_INT, TAG_SOURCEIP, ip),
        compact_int_tag(ED2K_TAG_UINT16, TAG_SOURCEPORT, tcp_port),
    ]
    if udp_port is not None:
        tags.append(compact_int_tag(ED2K_TAG_UINT16, TAG_SOURCEUPORT, udp_port))
    if unknown_optional:
        tags.append(compact_int_tag(ED2K_TAG_UINT8, 0xEE, 0x42))
    body = id_bytes(answer_fill) + bytes([len(tags)])
    return body + b"".join(tags)


def build_search_res(
    sender_fill: int,
    target_fill: int,
    entries: list[bytes],
    *,
    count: int | None = None,
) -> bytes:
    n = len(entries) if count is None else count
    return (
        id_bytes(sender_fill)
        + id_bytes(target_fill)
        + struct.pack("<H", n)
        + b"".join(entries)
    )


def fixtures() -> dict[str, bytes]:
    one = highid_entry(0xCD, 0x01020304, 4662, 4672)
    two_a = highid_entry(0x01, 0x01020304, 4662, 4672)
    two_b = highid_entry(0x02, 0x05060708, 4663, 4673)
    unknown = highid_entry(0xCD, 0x01020304, 4662, 4672, unknown_optional=True)
    return {
        "valid_one_entry.bin": build_search_res(0x11, 0xAA, [one]),
        "valid_two_entries.bin": build_search_res(0x11, 0xAA, [two_a, two_b]),
        "valid_unknown_optional_tag.bin": build_search_res(0x11, 0xAA, [unknown]),
        "bad_count_too_high.bin": build_search_res(0x11, 0xAA, [one], count=2),
        "bad_trailing_byte.bin": build_search_res(0x11, 0xAA, [one]) + b"\x00",
        "bad_truncated_after_answer_id.bin": build_search_res(0x11, 0xAA, [id_bytes(0xCD)]),
        "bad_header_short.bin": id_bytes(0x11) + id_bytes(0xAA)[:10],
        "bad_count_mid_word.bin": id_bytes(0x11) + id_bytes(0xAA) + b"\x01",
        "bad_truncate_in_tag_value.bin": (
            id_bytes(0x11)
            + id_bytes(0xAA)
            + struct.pack("<H", 1)
            + id_bytes(0xCD)
            + bytes([1])
            # Compact INT tag header + only 1 of 4 value bytes.
            + bytes([0x80 | ED2K_TAG_INT, TAG_SOURCEIP, 0x04])
        ),
    }


def to_cpp_array(name: str, data: bytes) -> str:
    hexes = ", ".join(f"0x{b:02X}" for b in data)
    return (
        f"// Fixture `{name}` from encode_search_res.py (executed reference encoder).\n"
        f"static const BYTE k_{name.replace('.', '_').replace('-', '_')}[] = {{\n"
        f"\t{hexes}\n"
        f"}};\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print-cpp", action="store_true")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
    )
    args = parser.parse_args()
    items = fixtures()
    if args.print_cpp:
        for name, data in items.items():
            print(to_cpp_array(name, data))
        return 0

    args.out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "provenance": "executed_reference_encoder",
        "encoder": "tests/fixtures/kad/search_res/encode_search_res.py",
        "layout": "KADEMLIA2_SEARCH_RES <SenderID16><TargetID16><Count2LE>[<AnswerID16><TagCount1><tags>]*",
        "references": [
            "emulebb@9c319019",
            "irwir/eMule@88a8c8f",
            "amule-org/amule@46f0b12bd",
        ],
        "fixtures": {},
    }
    for name, data in items.items():
        path = args.out_dir / name
        path.write_bytes(data)
        manifest["fixtures"][name] = {
            "sha256": __import__("hashlib").sha256(data).hexdigest(),
            "size": len(data),
            "expect_parse_ok": name.startswith("valid_"),
        }
    (args.out_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(items)} fixtures to {args.out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
