#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract the production CBuffer methods used by the AddBuffer regression.

EnvyTests cannot include Buffer.cpp: that translation unit starts with the
MFC precompiled header, and compiling the real CBuffer symbols collides with
the query-hash stub constructor. The extracted bodies stay the production
methods. Missing or ambiguous method boundaries fail the build.
"""

import argparse
from pathlib import Path

from extract_thex_test_methods import extract


METHODS = (
	"CBuffer::CBuffer()",
	"CBuffer::~CBuffer()",
	"bool CBuffer::Add(",
	"void CBuffer::Remove(",
	"DWORD CBuffer::AddBuffer(CBuffer* pBuffer, const size_t nLength)",
	"bool CBuffer::EnsureBuffer(",
)


def main():
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--output", type=Path, required=True)
	args = parser.parse_args()
	root = Path(__file__).resolve().parent.parent
	source = (root / "Envy/Buffer.cpp").read_bytes().replace(b"\r\n", b"\n").decode("latin1")
	defines = []
	for line in source.split("\n"):
		if line.startswith("#define BLOCK_SIZE") or line.startswith("#define BLOCK_MASK"):
			defines.append(line)
	if len(defines) != 2:
		raise SystemExit("Expected BLOCK_SIZE and BLOCK_MASK in Envy/Buffer.cpp")
	output = ["// Extracted unchanged from the current checkout; do not edit.\n"]
	output.extend(line + "\n" for line in defines)
	for signature in METHODS:
		body, line = extract(source, signature)
		output.append(f'#line {line} "Envy/Buffer.cpp"\n{body}\n')
	args.output.parent.mkdir(parents=True, exist_ok=True)
	args.output.write_bytes("".join(output).encode("latin1"))


if __name__ == "__main__":
	main()
