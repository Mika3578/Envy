#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare .github/labels.yml to remote labels (dry-run by default).

Never deletes undeclared remote labels. Create/update requires --apply and
explicit --i-authorize-remote-mutations (Phase E).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

from labels_lib import diff_remote_vs_declared, load_labels_doc

ROOT = Path(__file__).resolve().parents[2]


def _gh_api_paginate(path: str) -> list[dict[str, Any]]:
	proc = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		["gh", "api", path, "--paginate"],
		check=True,
		capture_output=True,
		text=True,
	)
	# --paginate may concatenate JSON arrays
	text = proc.stdout.strip()
	if not text:
		return []
	decoder = json.JSONDecoder()
	items: list[dict[str, Any]] = []
	idx = 0
	while idx < len(text):
		while idx < len(text) and text[idx].isspace():
			idx += 1
		if idx >= len(text):
			break
		chunk, offset = decoder.raw_decode(text[idx:])
		idx += offset
		if isinstance(chunk, list):
			items.extend(chunk)
		elif isinstance(chunk, dict):
			items.append(chunk)
	return items


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--repo", default="Mika3578/Envy")
	parser.add_argument("--labels", type=Path, default=ROOT / ".github" / "labels.yml")
	parser.add_argument("--remote-json", type=Path, help="Use a saved remote inventory instead of API")
	parser.add_argument("--apply", action="store_true", help="Apply create/update (requires auth flag)")
	parser.add_argument(
		"--i-authorize-remote-mutations",
		action="store_true",
		help="Explicit Phase E authorization for remote label create/update",
	)
	parser.add_argument("--create-proposed", action="store_true", help="Also create state=proposed labels")
	parser.add_argument("--json", action="store_true", dest="as_json")
	args = parser.parse_args(argv)

	doc = load_labels_doc(args.labels)
	if args.remote_json:
		remote = json.loads(args.remote_json.read_text(encoding="utf-8"))
	else:
		remote = _gh_api_paginate(f"repos/{args.repo}/labels")

	report = diff_remote_vs_declared(remote, doc)
	if args.as_json:
		print(json.dumps(report, indent=2, sort_keys=True))
	else:
		print("sync_labels: dry-run report" if not args.apply else "sync_labels: apply mode")
		for key in (
			"missing_remote_live",
			"proposed_absent",
			"undeclared_remote",
			"color_mismatch",
			"description_mismatch",
		):
			values = report[key]
			print(f"{key}: {len(values)}")
			for name in values[:20]:
				print(f"  - {name}")
			if len(values) > 20:
				print(f"  ... ({len(values) - 20} more)")
		print("auto_delete_undeclared: false (undeclared remote labels are preserved)")

	if not args.apply:
		return 0

	if not args.i_authorize_remote_mutations:
		print("refusing --apply without --i-authorize-remote-mutations", file=sys.stderr)
		return 2

	declared = {item["name"]: item for item in doc.get("labels") or []}
	# Create missing live (and optionally proposed)
	to_create = list(report["missing_remote_live"])
	if args.create_proposed:
		to_create.extend(report["proposed_absent"])
	for name in to_create:
		item = declared[name]
		payload = {
			"name": name,
			"color": item["color"],
			"description": item.get("description") or "",
		}
		subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
			["gh", "api", f"repos/{args.repo}/labels", "-f", f"name={payload['name']}",
			 "-f", f"color={payload['color']}", "-f", f"description={payload['description']}"],
			check=True,
		)
		print(f"created: {name}")

	# Update color/description mismatches for declared labels only
	for name in sorted(set(report["color_mismatch"]) | set(report["description_mismatch"])):
		item = declared[name]
		# Encode '/' as well (e.g. area: ci/cd); default quote() leaves '/' intact.
		encoded = quote(name, safe="")
		subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
			[
				"gh",
				"api",
				"-X",
				"PATCH",
				f"repos/{args.repo}/labels/{encoded}",
				"-f",
				f"new_name={name}",
				"-f",
				f"color={item['color']}",
				"-f",
				f"description={item.get('description') or ''}",
			],
			check=True,
		)
		print(f"updated: {name}")

	print("sync_labels: never deletes undeclared remote labels")
	return 0


if __name__ == "__main__":
	sys.exit(main())
