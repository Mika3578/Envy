#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# This file is part of Envy (getenvy.com) (C) 2016-2026
"""Use the production DU item logic without linking the MFC network stack."""

import argparse
from pathlib import Path
import re
from tempfile import TemporaryDirectory


def only_match(pattern, source):
    matches = re.findall(pattern, source, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"Expected one production DU statement: {pattern}")
    return matches[0]


def du_branch(method):
    # Keep the entire DU branch, including the production Find minimum.
    return only_match(
        r"^[ \t]*if[^\n]*\bGGEP_HEADER_DAILY_AVERAGE_UPTIME\b[^\n]*"
        r"\n(?:[^\n]+\n)+",
        method,
    )


def generate(envy):
    from extract_thex_test_methods import extract

    def read(name):
        return (envy / name).read_text(encoding="latin1")

    ggep = read("GGEP.cpp")
    methods = (
        "CGGEPBlock::CGGEPBlock()", "CGGEPBlock::~CGGEPBlock()",
        "void CGGEPBlock::Clear(", "CGGEPItem* CGGEPBlock::Add(",
        "CGGEPItem* CGGEPBlock::Find(", "CGGEPItem::CGGEPItem(",
        "CGGEPItem::~CGGEPItem()", "void CGGEPItem::Read(",
        "void CGGEPItem::Write(", "void CGGEPItem::WriteVary(",
    )
    output = [extract(ggep, method)[0] for method in methods]
    output.append(only_match(
        r"^const LPCTSTR GGEP_HEADER_DAILY_AVERAGE_UPTIME\b[^\n]+",
        read("G1Packet.h"),
    ))
    for kind in ("Neighbour", "Packet"):
        source = read(f"G1{kind}.cpp")
        ping, _ = extract(source, f"BOOL CG1{kind}::OnPing(")
        pong, _ = extract(source, f"BOOL CG1{kind}::OnPong(")
        init = only_match(r"^[ \t]*DWORD[ \t]+nUptime\b[^\n]+", pong)
        output.append(f"void Write{kind}DU(CGGEPBlock& pGGEP, StableTime Network)\n"
                      f"{{\n{du_branch(ping)}}}\n")
        output.append(f"DWORD Read{kind}DU(const CGGEPBlock& pGGEP)\n"
                      f"{{\n{init}\n{du_branch(pong)}\treturn nUptime;\n}}\n")
    return "\n".join(output).encode("latin1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    envy = Path(__file__).resolve().parent.parent / "Envy"

    try:
        # A failed run must not leave the previous include available to compile.
        try:
            args.output.unlink()
        except FileNotFoundError:
            pass
        contents = generate(envy)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=args.output.parent) as temp_dir:
            temporary = Path(temp_dir) / args.output.name
            temporary.write_bytes(contents)
            temporary.replace(args.output)
    except (ImportError, OSError, ValueError) as error:
        parser.exit(1, f"GGEP DU test extraction failed: {error}\n")


if __name__ == "__main__":
    main()
