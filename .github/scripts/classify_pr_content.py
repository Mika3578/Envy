#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify a pull request from fixture title/body/paths (dry-run only).

No network, no subprocess, no label mutations. Path files must stay under
the repository root.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from labels_lib import ROOT, classify_pr_content, require_repo_path


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--title", default="")
	parser.add_argument("--body", default="")
	parser.add_argument("--paths-file", default="", help="Newline-separated paths under the repo")
	parser.add_argument("--existing", default="")
	parser.add_argument("--json", action="store_true", dest="as_json")
	args = parser.parse_args(argv)

	existing = [part.strip() for part in args.existing.split(",") if part.strip()]
	if args.paths_file:
		paths_path = require_repo_path(Path(args.paths_file), root=ROOT)
		with paths_path.open(encoding="utf-8") as handle:
			paths = [line.strip() for line in handle if line.strip()]
	else:
		paths = []

	result = classify_pr_content(title=args.title, body=args.body, paths=paths, existing_labels=existing)
	if args.as_json:
		print(json.dumps(result, indent=2, sort_keys=True))
	else:
		print("add:", ", ".join(result["add"]) or "(none)")
		for reason in result["skip_reasons"]:
			print("skip:", reason)
	return 0


if __name__ == "__main__":
	sys.exit(main())
