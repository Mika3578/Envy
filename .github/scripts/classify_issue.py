#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify an issue and optionally apply additive labels via gh.

Default mode is dry-run. Pass --apply to mutate labels (requires gh auth).
Never sets or changes priority labels. Never removes existing labels.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from typing import Any

from labels_lib import classify_issue


def _gh_json(args: list[str]) -> Any:
	proc = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		["gh", *args],
		check=True,
		capture_output=True,
		text=True,
	)
	return json.loads(proc.stdout)


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--repo", default="", help="owner/name; empty uses gh default")
	parser.add_argument("--number", type=int, help="Issue number to classify")
	parser.add_argument("--title", default="", help="Issue title (fixture mode)")
	parser.add_argument("--body", default="", help="Issue body (fixture mode)")
	parser.add_argument("--existing", default="", help="Comma-separated existing labels")
	parser.add_argument("--apply", action="store_true", help="Apply additive labels with gh")
	parser.add_argument("--json", action="store_true", dest="as_json", help="Print JSON result")
	args = parser.parse_args(argv)

	if args.number is not None:
		repo_args = ["--repo", args.repo] if args.repo else []
		issue = _gh_json(["issue", "view", str(args.number), *repo_args, "--json", "title,body,labels"])
		title = issue.get("title") or ""
		body = issue.get("body") or ""
		existing = [item.get("name", "") for item in issue.get("labels") or []]
	else:
		title = args.title
		body = args.body
		existing = [part.strip() for part in args.existing.split(",") if part.strip()]

	result = classify_issue(title=title, body=body, existing_labels=existing)
	if args.as_json:
		print(json.dumps(result, indent=2, sort_keys=True))
	else:
		print("add:", ", ".join(result["add"]) or "(none)")
		for reason in result["skip_reasons"]:
			print("skip:", reason)

	if args.apply:
		if args.number is None:
			print("classify_issue: --apply requires --number", file=sys.stderr)
			return 2
		if not result["add"]:
			return 0
		repo_args = ["--repo", args.repo] if args.repo else []
		# Additive only: gh issue edit --add-label
		subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
			["gh", "issue", "edit", str(args.number), *repo_args, "--add-label", ",".join(result["add"])],
			check=True,
		)
	return 0


if __name__ == "__main__":
	sys.exit(main())
