#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract the production CGGEPBlock read path used by the item-limit regression.

EnvyTests cannot include GGEP.cpp: it starts with the MFC precompiled header.
The extracted bodies stay the production methods. Missing or ambiguous method
boundaries fail the build.
"""

import argparse
from pathlib import Path

from extract_thex_test_methods import extract


METHODS = (
	"CGGEPBlock::CGGEPBlock()",
	"CGGEPBlock::~CGGEPBlock()",
	"void CGGEPBlock::Clear()",
	"BOOL CGGEPBlock::ReadInternal()",
	"BYTE CGGEPBlock::ReadByte()",
	"CGGEPItem* CGGEPBlock::ReadItem(BYTE nFlags)",
	"CGGEPItem::CGGEPItem(LPCTSTR pszID)",
	"CGGEPItem::~CGGEPItem()",
)


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--output", type=Path, required=True)
	args = parser.parse_args()
	root = Path(__file__).resolve().parent.parent
	source = (root / "Envy/GGEP.cpp").read_bytes().replace(b"\r\n", b"\n").decode("latin1")
	output = ["// Extracted unchanged from the current checkout; do not edit.\n"]
	for signature in METHODS:
		body, line = extract(source, signature)
		output.append(f'#line {line} "Envy/GGEP.cpp"\n{body}\n')
	args.output.parent.mkdir(parents=True, exist_ok=True)
	args.output.write_bytes("".join(output).encode("latin1"))


if __name__ == "__main__":
	main()
