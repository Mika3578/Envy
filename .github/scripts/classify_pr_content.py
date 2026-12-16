#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Classify a pull request from paths and conservative title signals.

Default dry-run. --apply adds labels only. Does not remove labels and does
not enable actions/labeler sync-labels semantics.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from labels_lib import (
	ROOT,
	classify_pr_content,
	require_issue_number,
	require_label_names,
	require_repo,
	require_repo_path,
)


def _gh_pr_view(*, number: int, repo: str) -> Any:
	number = require_issue_number(number)
	cmd = ["gh", "pr", "view", str(number), "--json", "title,body,labels,files"]
	if repo:
		cmd.extend(["--repo", require_repo(repo)])
	proc = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		cmd,
		check=True,
		capture_output=True,
		text=True,
	)
	return json.loads(proc.stdout)


def _gh_pr_add_labels(*, number: int, repo: str, labels: list[str]) -> None:
	number = require_issue_number(number)
	safe_labels = require_label_names(labels)
	if not safe_labels:
		return
	cmd = ["gh", "pr", "edit", str(number), "--add-label", ",".join(safe_labels)]
	if repo:
		cmd.extend(["--repo", require_repo(repo)])
	subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		cmd,
		check=True,
	)


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--repo", default="")
	parser.add_argument("--number", type=int)
	parser.add_argument("--title", default="")
	parser.add_argument("--body", default="")
	parser.add_argument("--paths-file", default="", help="Newline-separated paths under the repo")
	parser.add_argument("--existing", default="")
	parser.add_argument("--apply", action="store_true")
	parser.add_argument("--json", action="store_true", dest="as_json")
	args = parser.parse_args(argv)

	repo = require_repo(args.repo) if args.repo else ""

	if args.number is not None:
		pr = _gh_pr_view(number=args.number, repo=repo)
		title = pr.get("title") or ""
		body = pr.get("body") or ""
		existing = [item.get("name", "") for item in pr.get("labels") or []]
		paths = [item.get("path", "") for item in pr.get("files") or []]
	else:
		title = args.title
		body = args.body
		existing = [part.strip() for part in args.existing.split(",") if part.strip()]
		if args.paths_file:
			paths_path = require_repo_path(Path(args.paths_file), root=ROOT)
			with paths_path.open(encoding="utf-8") as handle:
				paths = [line.strip() for line in handle if line.strip()]
		else:
			paths = []

	result = classify_pr_content(title=title, body=body, paths=paths, existing_labels=existing)
	if args.as_json:
		print(json.dumps(result, indent=2, sort_keys=True))
	else:
		print("add:", ", ".join(result["add"]) or "(none)")
		for reason in result["skip_reasons"]:
			print("skip:", reason)

	if args.apply:
		if args.number is None:
			print("classify_pr_content: --apply requires --number", file=sys.stderr)
			return 2
		_gh_pr_add_labels(number=args.number, repo=repo, labels=result["add"])
	return 0


if __name__ == "__main__":
	sys.exit(main())
