# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate the generated HTML payloads after an Envy build."""

import argparse
import gzip
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="Envy executable from this build")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    image = args.executable.read_bytes()
    for page in ("About", "Browser"):
        source = root / "Envy" / "Res" / (page + ".htm")
        output = source.with_suffix(".htm.gz")
        relative = output.relative_to(root).as_posix()
        tracked = subprocess.check_output(["git", "ls-files", "--", relative], cwd=root)
        if tracked:
            raise SystemExit(f"{relative} must be a generated file")
        subprocess.run(["git", "check-ignore", "-q", "--", relative], cwd=root, check=True)
        data = output.read_bytes()
        if data[:8] != bytes.fromhex("1f 8b 08 00 00 00 00 00"):
            raise SystemExit(f"Unexpected gzip header for {page}")
        if gzip.decompress(data) != source.read_bytes():
            raise SystemExit(f"Stale HTML resource for {page}")
        if data not in image:
            raise SystemExit(f"Missing compressed payload in executable for {page}")
        print(f"Verified {page} HTML and embedded gzip data")


if __name__ == "__main__":
    main()
