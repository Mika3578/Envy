#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify an issue from fixture text (dry-run only).

No network, no subprocess, no label mutations. Workflows apply labels after
calling labels_lib.classify_issue with trusted GitHub event fields.
"""

from __future__ import annotations

import argparse
import json
import sys

from labels_lib import classify_issue


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--title", default="", help="Issue title (fixture mode)")
	parser.add_argument("--body", default="", help="Issue body (fixture mode)")
	parser.add_argument("--existing", default="", help="Comma-separated existing labels")
	parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON result")
	args = parser.parse_args(argv)

	existing = [part.strip() for part in args.existing.split(",") if part.strip()]
	result = classify_issue(title=args.title, body=args.body, existing_labels=existing)
	if args.as_json:
		print(json.dumps(result, indent=2, sort_keys=True))
	else:
		print("add:", ", ".join(result["add"]) or "(none)")
		for reason in result["skip_reasons"]:
			print("skip:", reason)
	return 0


if __name__ == "__main__":
	sys.exit(main())
