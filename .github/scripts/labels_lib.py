#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers for Envy GitHub label automation.

Deterministic parsing and validation only. Does not call the GitHub API
and never mutates repository state.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

try:
	import yaml  # type: ignore
except ImportError:  # pragma: no cover - CI image normally has PyYAML
	yaml = None


HEX_RE = re.compile(r"^[0-9A-Fa-f]{6}$")
TITLE_TAG_RE = re.compile(r"\[([^\]]+)\]")

# Maps issue-form dropdown values / title tags -> label names that exist
# in .github/labels.yml (live) or are proposed.
PROTOCOL_MAP = {
	"ed2k": "protocol: ed2k",
	"edonkey": "protocol: ed2k",
	"emule": "protocol: ed2k",
	"kad": "protocol: kad",
	"kademlia": "protocol: kad",
	"bittorrent": "bittorrent",
	"torrent": "bittorrent",
	"bt": "bittorrent",
	"gnutella": "protocol: gnutella",
	"g1": "protocol: gnutella",
	"g2": "protocol: gnutella",
	"gnutella2": "protocol: gnutella",
	"nmdc": "protocol: nmdc",
	"dc": "protocol: nmdc",
	"dc++": "protocol: nmdc",
	"direct-connect": "protocol: nmdc",
	"adc": "protocol: adc",
	"adcs": "protocol: adc",
}

AREA_MAP = {
	"network": "area: network",
	"connectivity": "area: network",
	"nat": "area: network",
	"ui": "area: ui",
	"ux": "area: ui",
	"gui": "area: ui",
	"search": "area: search",
	"transfers": "area: transfers",
	"downloads": "area: transfers",
	"uploads": "area: transfers",
	"library": "area: library",
	"hashing": "area: library",
	"settings": "area: settings",
	"docs": "area: docs",
	"documentation": "area: docs",
	"tests": "area: tests",
	"test": "area: tests",
	"release": "area: release",
	"packaging": "area: release",
	"crash": "area: crash",
	"portability": "area: portability",
	"architecture": "area: architecture",
	"api": "area: api",
	"remote": "area: api",
	"process": "area: process",
	"workflow": "area: process",
	"diagnostics": "area: diagnostics",
	"privacy": "area: privacy",
	"build": "area: build",
	"ci": "area: ci/cd",
	"ci/cd": "area: ci/cd",
}

OS_MAP = {
	"windows": "os: windows",
	"win32": "os: win32",
	"x86": "os: win32",
	"x64": "os: x64",
	"amd64": "os: x64",
	"arm64": "os: arm64",
	"aarch64": "os: arm64",
	"linux": "os: linux",
	"macos": "os: macos",
	"mac": "os: macos",
	"osx": "os: macos",
}

TYPE_FROM_FORM = {
	"bug": "bug",
	"enhancement": "enhancement",
	"feature": "enhancement",
	"documentation": "documentation",
	"question": "question",
	"performance": "type: performance",
	"security": "type: security",
	"task": "type: task",
}

# Path -> labels for PR content helpers (complementary to labeler.yml).
# Shared network paths map to area: network only, never every protocol.
PATH_PROTOCOL_RULES: list[tuple[re.Pattern[str], str]] = [
	(re.compile(r"(?i)^Envy/(ED|Ed2k|DownloadTransferED2K)"), "protocol: ed2k"),
	(re.compile(r"(?i)^Envy/(Kad|Kademlia)"), "protocol: kad"),
	(re.compile(r"(?i)^Envy/(BT|BitTorrent|DownloadTransferBT|UploadTransferBT|DownloadWithTorrent|DlgTorrent)"), "bittorrent"),
	(re.compile(r"(?i)^TorrentEnvy/"), "bittorrent"),
	(re.compile(r"(?i)^Services/LibUTP/"), "bittorrent"),
	(re.compile(r"(?i)^Envy/(G1|G2)"), "protocol: gnutella"),
	(re.compile(r"(?i)^Envy/(DC|DcNmdc|DcAdc|DownloadTransferDC|UploadTransferDC)"), "protocol: nmdc"),
]

PATH_AREA_RULES: list[tuple[re.Pattern[str], str]] = [
	(re.compile(r"(?i)^Envy/(Wnd|Dlg|Ctrl|CoolInterface|Skin)"), "area: ui"),
	(re.compile(r"(?i)^Envy/(Download|Upload|Transfer|Queue)"), "area: transfers"),
	(re.compile(r"(?i)^Envy/(Library|Hash|Hashes/|SharedFile)"), "area: library"),
	(re.compile(r"(?i)^Envy/(Query|Search|ManagedSearch)"), "area: search"),
	(re.compile(r"(?i)^Envy/(Settings|DlgSettings)"), "area: settings"),
	(re.compile(r"(?i)^Envy/(Datagram|Handshake|Neighbour|Network|Connection|HostCache|Discovery)"), "area: network"),
	(re.compile(r"(?i)^Envy/(WndPacket|WndSearchMonitor|Graph|Statistics)"), "area: diagnostics"),
	(re.compile(r"(?i)^tests/"), "area: tests"),
	(re.compile(r"(?i)^\.github/"), "area: ci/cd"),
	(re.compile(r"(?i)^docs/"), "area: docs"),
	(re.compile(r"(?i).*\.md$"), "area: docs"),
	(re.compile(r"(?i)^Installer/"), "area: release"),
	(re.compile(r"(?i)^Plugins/"), "plugins"),
]

PRIORITY_LABELS = {
	"priority: P0",
	"priority: P1",
	"priority: P2",
	"priority: P3",
	"priority: P4",
	"priority: P5",
}

PROTECTED_EXACT = {
	"stage:live-test",
	"build",
	"ci",
	"core",
	"bittorrent",
	"plugins",
	"installer",
	"translations",
	"skins",
	"third-party",
	"documentation",
	"dependencies",
	"npm",
	"vcpkg",
	"github-actions",
	"stale",
	"encoding-migration",
}

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
LABEL_NAME_RE = re.compile(r"^[A-Za-z0-9:./ _+-]{1,64}$")
ROOT = Path(__file__).resolve().parents[2]


def require_repo(repo: str) -> str:
	"""Return a GitHub owner/name string or raise ValueError."""
	value = (repo or "").strip()
	if not REPO_RE.fullmatch(value):
		raise ValueError(f"invalid repository id: {repo!r}")
	return value


def require_issue_number(number: int) -> int:
	if not isinstance(number, int) or isinstance(number, bool) or number < 1:
		raise ValueError(f"invalid issue/PR number: {number!r}")
	return number


def require_label_names(names: list[str]) -> list[str]:
	cleaned: list[str] = []
	for name in names:
		value = (name or "").strip()
		if not value:
			continue
		if not LABEL_NAME_RE.fullmatch(value):
			raise ValueError(f"invalid label name: {name!r}")
		cleaned.append(value)
	return cleaned


def require_repo_path(path: Path, *, root: Path | None = None) -> Path:
	"""Resolve path and require it to stay under the repository root."""
	base = (root or ROOT).resolve()
	resolved = path.expanduser().resolve(strict=False)
	try:
		resolved.relative_to(base)
	except ValueError as exc:
		raise ValueError(f"path escapes repository root: {path}") from exc
	return resolved


def load_labels_doc(path: Path) -> dict[str, Any]:
	safe_path = require_repo_path(path if isinstance(path, Path) else Path(path), root=ROOT)
	text = safe_path.read_text(encoding="utf-8")
	if yaml is not None:
		doc = yaml.safe_load(text)
		if not isinstance(doc, dict):
			raise ValueError(f"{safe_path}: expected mapping at root")
		return doc
	# Minimal fallback parser for the fields we emit (no third-party install).
	return _parse_labels_yaml_fallback(text)


def _parse_labels_yaml_fallback(text: str) -> dict[str, Any]:
	labels: list[dict[str, str]] = []
	current: dict[str, str] | None = None
	auto_delete = False
	for raw in text.splitlines():
		line = raw.rstrip()
		if line.startswith("  - name:"):
			if current:
				labels.append(current)
			name = line.split(":", 1)[1].strip().strip('"')
			current = {"name": name}
		elif current is not None and line.startswith("    ") and ":" in line:
			key, value = line.strip().split(":", 1)
			current[key.strip()] = value.strip().strip('"')
		elif "auto_delete_undeclared:" in line:
			auto_delete = line.split(":", 1)[1].strip().lower() == "true"
	if current:
		labels.append(current)
	return {
		"labels": labels,
		"version": 1,
		"sync_policy": {"auto_delete_undeclared": auto_delete},
	}


def validate_labels_doc(doc: dict[str, Any]) -> list[str]:
	errors: list[str] = []
	labels = doc.get("labels")
	if not isinstance(labels, list) or not labels:
		return ["labels: must be a non-empty list"]

	seen: set[str] = set()
	for index, item in enumerate(labels):
		if not isinstance(item, dict):
			errors.append(f"labels[{index}]: must be a mapping")
			continue
		name = item.get("name")
		color = item.get("color")
		description = item.get("description")
		if not isinstance(name, str) or not name.strip():
			errors.append(f"labels[{index}]: missing name")
			continue
		if name in seen:
			errors.append(f"duplicate label name: {name}")
		seen.add(name)
		if not isinstance(color, str) or not HEX_RE.match(color):
			errors.append(f"{name}: color must be 6 hex digits")
		if not isinstance(description, str) or not description.strip():
			errors.append(f"{name}: description required")
		elif len(description) > 100:
			errors.append(f"{name}: description exceeds 100 characters")
		state = item.get("state", "live")
		if state not in {"live", "proposed"}:
			errors.append(f"{name}: state must be live or proposed")
		category = item.get("category")
		if not isinstance(category, str) or not category.strip():
			errors.append(f"{name}: category required")

	policy = doc.get("sync_policy") or {}
	if policy.get("auto_delete_undeclared") is True:
		errors.append("sync_policy.auto_delete_undeclared must remain false")
	return errors


def declared_names(doc: dict[str, Any], *, include_proposed: bool = True) -> set[str]:
	names: set[str] = set()
	for item in doc.get("labels") or []:
		if not isinstance(item, dict):
			continue
		name = item.get("name")
		state = item.get("state", "live")
		if not isinstance(name, str):
			continue
		if state == "proposed" and not include_proposed:
			continue
		names.add(name)
	return names


def parse_issue_form_fields(body: str) -> dict[str, str]:
	"""Extract GitHub issue-form field values from rendered markdown bodies."""
	fields: dict[str, str] = {}
	if not body:
		return fields
	# Forms render as ### Heading\n\nvalue
	parts = re.split(r"(?m)^###\s+", body)
	for part in parts[1:]:
		lines = part.splitlines()
		if not lines:
			continue
		key = lines[0].strip().lower()
		value_lines = [ln.strip() for ln in lines[1:] if ln.strip() and ln.strip() != "_No response_"]
		if value_lines:
			fields[key] = "\n".join(value_lines)
	return fields


def _lookup(token: str, table: dict[str, str]) -> str | None:
	key = token.strip().lower()
	return table.get(key)


def classify_issue(
	*,
	title: str,
	body: str,
	existing_labels: list[str] | None = None,
) -> dict[str, Any]:
	"""Propose additive labels for an issue. Never invents priority.

	Returns dict with keys: add, skip_reasons, qualification.
	"""
	existing = set(existing_labels or [])
	add: set[str] = set()
	skip_reasons: list[str] = []
	fields = parse_issue_form_fields(body or "")
	blob = f"{title}\n{body}".lower()

	# Title bracket tags: [protocol][ed2k][network]
	for tag in TITLE_TAG_RE.findall(title or ""):
		for table in (PROTOCOL_MAP, AREA_MAP, OS_MAP, TYPE_FROM_FORM):
			mapped = _lookup(tag, table)
			if mapped:
				add.add(mapped)

	# Form fields
	for key, value in fields.items():
		for token in re.split(r"[,/\n]+", value):
			token = token.strip()
			if not token:
				continue
			# Architecture dropdown values
			if "architecture" in key:
				mapped = _lookup(token.split()[0], OS_MAP)
				if mapped:
					add.add(mapped)
			if key in {"protocol", "protocol / network", "protocoles", "network type", "network"} or "protocol" in key:
				# Multi-select may mix concrete protocols with "not protocol-specific".
				# Skip only the non-protocol tokens; keep BitTorrent/Gnutella/etc.
				low_token = token.lower()
				if "not protocol" in low_token or low_token.strip() in {"cross-network", "cross-network / not protocol-specific"}:
					continue
				if "cross-network" in low_token and "bittorrent" not in low_token and "ed2k" not in low_token:
					# Pure cross-network option without a concrete protocol name.
					if not any(p in low_token for p in ("kad", "gnutella", "nmdc", "adc", "torrent")):
						continue
				mapped = _lookup(token, PROTOCOL_MAP)
				if mapped:
					add.add(mapped)
				if "ed2k" in low_token or "emule" in low_token or "edonkey" in low_token:
					add.add("protocol: ed2k")
				if "kad" in low_token:
					add.add("protocol: kad")
				if "bittorrent" in low_token:
					add.add("bittorrent")
				if "gnutella" in low_token:
					add.add("protocol: gnutella")
				if "nmdc" in low_token or "direct connect" in low_token:
					add.add("protocol: nmdc")
				if re.search(r"\badc\b", low_token):
					add.add("protocol: adc")

			if key in {"component", "composant", "area"} or "component" in key:
				mapped = _lookup(token.split()[0].strip("()"), AREA_MAP)
				if mapped:
					add.add(mapped)
				# Feature form options like "BitTorrent (...)"
				low = token.lower()
				if "bittorrent" in low:
					add.add("bittorrent")
				if "gnutella" in low or "edonkey" in low or "dc++" in low:
					# Shared multi-network option: do not stamp every protocol.
					add.add("area: network")
				if "ui" in low or "skin" in low:
					add.add("area: ui")
				if "installer" in low:
					add.add("installer")
				if "plugin" in low:
					add.add("plugins")
				if "build" in low or "ci" in low:
					add.add("area: ci/cd")
				if "documentation" in low or "translation" in low:
					add.add("area: docs")

	# Lightweight keyword fallback when no structured fields matched protocols
	if not any(label.startswith("protocol:") or label == "bittorrent" for label in add):
		for token, label in PROTOCOL_MAP.items():
			if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", blob):
				add.add(label)

	# Insufficient information -> qualification, not invented classification
	has_type = bool(existing & {"bug", "enhancement", "documentation", "question", "type: performance", "type: security", "type: task"}) or bool(
		add & {"bug", "enhancement", "documentation", "question", "type: performance", "type: security", "type: task"}
	)
	qualification = None
	if not has_type and not fields and len((title or "").strip()) < 8:
		qualification = "triage"
		add.add("triage")
		skip_reasons.append("insufficient information; applied triage only")

	# Never auto-assign or change priority
	for label in list(add):
		if label in PRIORITY_LABELS:
			add.discard(label)
			skip_reasons.append(f"refused automatic priority: {label}")

	# Preserve existing labels: only propose additions
	add -= existing

	# Do not invent critical priority from user text like "P0" / "critical"
	if re.search(r"\b(p0|critical|blocker)\b", blob):
		skip_reasons.append("user claimed critical severity; priority left for maintainer")

	return {
		"add": sorted(add),
		"skip_reasons": skip_reasons,
		"qualification": qualification,
		"fields": fields,
	}


def classify_paths(paths: list[str]) -> dict[str, Any]:
	"""Map changed paths to protocol/area labels without inventing protocols for shared files."""
	add: set[str] = set()
	for path in paths:
		norm = path.replace("\\", "/")
		for pattern, label in PATH_PROTOCOL_RULES:
			if pattern.search(norm):
				add.add(label)
		for pattern, label in PATH_AREA_RULES:
			if pattern.search(norm):
				add.add(label)
	return {"add": sorted(add)}


def classify_pr_content(*, title: str, body: str, paths: list[str], existing_labels: list[str] | None = None) -> dict[str, Any]:
	"""Additive PR classification from paths + conservative title signals."""
	existing = set(existing_labels or [])
	path_result = classify_paths(paths)
	add = set(path_result["add"])
	skip_reasons: list[str] = []
	title_l = (title or "").lower()

	# Conventional commit type is a weak signal only:
	# type: / type!: / type(scope): / type(scope)!:
	def _conventional_type(prefix: str) -> bool:
		return bool(
			re.match(rf"^{re.escape(prefix)}(?:\([^)]*\))?!(?::|\s)", title_l)
			or re.match(rf"^{re.escape(prefix)}(?:\(|:|\s)", title_l)
		)

	if _conventional_type("docs"):
		add.add("documentation")
	if _conventional_type("ci"):
		add.add("ci")
	if _conventional_type("build"):
		add.add("build")
	if _conventional_type("test"):
		add.add("area: tests")

	# fix:/feat: are NOT sufficient proof of regression/feature completeness.
	if title_l.startswith("fix"):
		skip_reasons.append("fix: prefix is not treated as proof of regression")
	if title_l.startswith("feat"):
		skip_reasons.append("feat: prefix is not treated as proof of feature completeness")

	# Do not copy issue labels blindly; ignore closing-keyword issues for labeling.
	if re.search(r"(?i)\b(fixes|closes|resolves)\s+#\d+", body or ""):
		skip_reasons.append("linked issue present; issue labels are not copied onto the PR")

	add -= existing
	add = {label for label in add if label not in PRIORITY_LABELS}
	return {"add": sorted(add), "skip_reasons": skip_reasons}


def diff_remote_vs_declared(
	remote: list[dict[str, Any]],
	doc: dict[str, Any],
) -> dict[str, Any]:
	"""Read-only divergence report. Never implies deletion."""
	declared = {item["name"]: item for item in doc.get("labels") or [] if isinstance(item, dict) and "name" in item}
	remote_by_name = {item["name"]: item for item in remote if "name" in item}
	missing_remote = sorted(name for name, item in declared.items() if item.get("state") != "proposed" and name not in remote_by_name)
	proposed_absent = sorted(name for name, item in declared.items() if item.get("state") == "proposed" and name not in remote_by_name)
	undeclared_remote = sorted(name for name in remote_by_name if name not in declared)
	color_mismatch = []
	description_mismatch = []
	for name, item in declared.items():
		if name not in remote_by_name:
			continue
		remote_item = remote_by_name[name]
		if item.get("color", "").lower() != str(remote_item.get("color", "")).lower():
			color_mismatch.append(name)
		want = item.get("description") or ""
		have = remote_item.get("description") or ""
		if want != have:
			description_mismatch.append(name)
	return {
		"missing_remote_live": missing_remote,
		"proposed_absent": proposed_absent,
		"undeclared_remote": undeclared_remote,
		"color_mismatch": color_mismatch,
		"description_mismatch": description_mismatch,
		"auto_delete_undeclared": False,
	}
