#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validate .github/labels.yml and cross-check automation references."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from labels_lib import declared_names, load_labels_doc, validate_labels_doc

ROOT = Path(__file__).resolve().parents[2]


def _check_file_references(names: set[str]) -> list[str]:
	errors: list[str] = []
	labeler = ROOT / ".github" / "labeler.yml"
	if labeler.is_file():
		try:
			import yaml  # type: ignore
		except ImportError:  # pragma: no cover
			yaml = None
		text = labeler.read_text(encoding="utf-8")
		if yaml is not None:
			doc = yaml.safe_load(text) or {}
			if isinstance(doc, dict):
				for name in doc:
					if name not in names:
						errors.append(f"labeler.yml references undeclared label: {name}")
		else:
			for line in text.splitlines():
				if not line or line.startswith(" ") or line.startswith("#") or line.startswith("-"):
					continue
				if ":" not in line:
					continue
				key = line.split(":", 1)[0].strip()
				if (key.startswith('"') and key.endswith('"')) or (key.startswith("'") and key.endswith("'")):
					name = key[1:-1]
				else:
					name = key
				if name and name not in names:
					errors.append(f"labeler.yml references undeclared label: {name}")

	stale = ROOT / ".github" / "workflows" / "stale.yml"
	if stale.is_file():
		text = stale.read_text(encoding="utf-8")
		for match in re.finditer(r"exempt-(?:issue|pr)-labels:\s*(.+)$", text, re.M):
			raw = match.group(1).strip().strip('"').strip("'")
			for part in raw.split(","):
				name = part.strip().strip('"').strip("'")
				if name and name not in names:
					errors.append(f"stale.yml exempts undeclared label: {name}")

	# settings.yml labels names should be a subset of declared live+proposed
	settings = ROOT / ".github" / "settings.yml"
	if settings.is_file():
		for match in re.finditer(r'^\s*-\s*name:\s*"([^"]+)"', settings.read_text(encoding="utf-8"), re.M):
			name = match.group(1)
			if name not in names:
				errors.append(f"settings.yml declares label absent from labels.yml: {name}")
	return errors


def main(argv: list[str] | None = None) -> int:
	parser = argparse.ArgumentParser(description=__doc__)
	parser.add_argument(
		"--labels",
		type=Path,
		default=ROOT / ".github" / "labels.yml",
		help="Path to declarative labels file",
	)
	args = parser.parse_args(argv)
	doc = load_labels_doc(args.labels)
	errors = validate_labels_doc(doc)
	names = declared_names(doc, include_proposed=True)
	errors.extend(_check_file_references(names))
	if errors:
		print("validate_labels: FAIL")
		for error in errors:
			print(f"  - {error}")
		return 1
	print(f"validate_labels: PASS ({len(names)} labels declared)")
	return 0


if __name__ == "__main__":
	sys.exit(main())
