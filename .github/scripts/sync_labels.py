#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare .github/labels.yml to a remote label inventory (dry-run by default).

Remote inventory is a JSON file produced by the caller (for example
`gh api --paginate repos/OWNER/REPO/labels`). This script does not invoke
`gh` or a shell. Optional --apply uses the GitHub REST API via https with
GITHUB_TOKEN and never deletes undeclared remote labels.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from labels_lib import (
	ROOT,
	diff_remote_vs_declared,
	load_labels_doc,
	require_label_names,
	require_repo,
	require_repo_path,
)

COLOR_RE = re.compile(r"^[0-9A-Fa-f]{6}$")
DEFAULT_LABELS = ROOT / ".github" / "labels.yml"


def _require_color(color: str) -> str:
	value = (color or "").strip()
	if not COLOR_RE.fullmatch(value):
		raise ValueError(f"invalid label color: {color!r}")
	return value


def _api_request(*, method: str, repo: str, path_suffix: str, payload: dict[str, str]) -> None:
	safe_repo = require_repo(repo)
	token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
	if not token:
		raise RuntimeError("GITHUB_TOKEN or GH_TOKEN is required for --apply")
	if not path_suffix.startswith("/"):
		raise ValueError(f"invalid API path suffix: {path_suffix!r}")
	url = f"https://api.github.com/repos/{safe_repo}{path_suffix}"
	body = json.dumps(payload).encode("utf-8")
	request = urllib.request.Request(
		url,
		data=body,
		method=method,
		headers={
			"Accept": "application/vnd.github+json",
			"Authorization": f"Bearer {token}",
			"Content-Type": "application/json",
			"X-GitHub-Api-Version": "2022-11-28",
			"User-Agent": "envy-label-sync",
		},
	)
	try:
		with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 — scheme fixed to https
			response.read()
	except urllib.error.HTTPError as exc:
		detail = exc.read().decode("utf-8", errors="replace")
		raise RuntimeError(f"GitHub API {method} {url} failed: {exc.code} {detail}") from exc


def _create_label(*, repo: str, name: str, color: str, description: str) -> None:
	safe_name = require_label_names([name])[0]
	safe_color = _require_color(color)
	_api_request(
		method="POST",
		repo=repo,
		path_suffix="/labels",
		payload={
			"name": safe_name,
			"color": safe_color,
			"description": (description or "")[:100],
		},
	)


def _update_label(*, repo: str, name: str, color: str, description: str) -> None:
	safe_name = require_label_names([name])[0]
	safe_color = _require_color(color)
	encoded = urllib.parse.quote(safe_name, safe="")
	_api_request(
		method="PATCH",
		repo=repo,
		path_suffix=f"/labels/{encoded}",
		payload={
			"new_name": safe_name,
			"color": safe_color,
			"description": (description or "")[:100],
		},
	)


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument("--repo", default="Mika3578/Envy")
	parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS)
	parser.add_argument(
		"--remote-json",
		type=Path,
		required=True,
		help="Remote label inventory JSON (under the repository root)",
	)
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
	remote_path = require_repo_path(args.remote_json, root=ROOT)
	remote = json.loads(remote_path.read_text(encoding="utf-8"))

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
