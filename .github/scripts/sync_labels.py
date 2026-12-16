#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare .github/labels.yml to remote labels (dry-run by default).

Never deletes undeclared remote labels. Create/update requires --apply and
explicit --i-authorize-remote-mutations (Phase E).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

from labels_lib import (
	ROOT,
	diff_remote_vs_declared,
	load_labels_doc,
	require_label_names,
	require_repo,
	require_repo_path,
)

COLOR_RE = re.compile(r"^[0-9A-Fa-f]{6}$")


def _gh_api_paginate(api_path: str) -> list[dict[str, Any]]:
	# api_path is constructed only from require_repo() output.
	if not re.fullmatch(r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/labels", api_path):
		raise ValueError(f"refusing unexpected gh api path: {api_path!r}")
	proc = subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		["gh", "api", api_path, "--paginate"],
		check=True,
		capture_output=True,
		text=True,
	)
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


def _require_color(color: str) -> str:
	value = (color or "").strip()
	if not COLOR_RE.fullmatch(value):
		raise ValueError(f"invalid label color: {color!r}")
	return value


def _create_label(*, repo: str, name: str, color: str, description: str) -> None:
	safe_repo = require_repo(repo)
	safe_name = require_label_names([name])[0]
	safe_color = _require_color(color)
	safe_description = (description or "")[:100]
	subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		[
			"gh",
			"api",
			f"repos/{safe_repo}/labels",
			"-f",
			f"name={safe_name}",
			"-f",
			f"color={safe_color}",
			"-f",
			f"description={safe_description}",
		],
		check=True,
	)


def _update_label(*, repo: str, name: str, color: str, description: str) -> None:
	safe_repo = require_repo(repo)
	safe_name = require_label_names([name])[0]
	safe_color = _require_color(color)
	safe_description = (description or "")[:100]
	encoded = quote(safe_name, safe="")
	subprocess.run(  # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-audit
		[
			"gh",
			"api",
			"-X",
			"PATCH",
			f"repos/{safe_repo}/labels/{encoded}",
			"-f",
			f"new_name={safe_name}",
			"-f",
			f"color={safe_color}",
			"-f",
			f"description={safe_description}",
		],
		check=True,
	)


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

	repo = require_repo(args.repo)
	labels_path = require_repo_path(args.labels, root=ROOT)
	doc = load_labels_doc(labels_path)
	if args.remote_json:
		remote_path = require_repo_path(args.remote_json, root=ROOT)
		remote = json.loads(remote_path.read_text(encoding="utf-8"))
	else:
		remote = _gh_api_paginate(f"repos/{repo}/labels")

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
	to_create = list(report["missing_remote_live"])
	if args.create_proposed:
		to_create.extend(report["proposed_absent"])
	for name in to_create:
		item = declared[name]
		_create_label(
			repo=repo,
			name=name,
			color=item["color"],
			description=item.get("description") or "",
		)
		print(f"created: {name}")

	for name in sorted(set(report["color_mismatch"]) | set(report["description_mismatch"])):
		item = declared[name]
		_update_label(
			repo=repo,
			name=name,
			color=item["color"],
			description=item.get("description") or "",
		)
		print(f"updated: {name}")

	print("sync_labels: never deletes undeclared remote labels")
	return 0


if __name__ == "__main__":
	sys.exit(main())
