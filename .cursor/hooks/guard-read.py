#!/usr/bin/env python3
"""Gate sensitive file reads (beforeReadFile).

Inspired by public Cursor hook packs (deny .env / private keys / credential
stores; allow committed samples like .env.example). Envy-tuned basenames.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_CONTENT_CHARS = 2_000_000
SAFE_ENV = frozenset({".env.example", ".env.sample", ".env.template"})
SENSITIVE_NAMES = frozenset(
	{
		".env",
		"credentials",
		"credentials.json",
		"id_rsa",
		"id_ed25519",
		"config.json",  # only when basename is exactly this under secrets paths — see below
	}
)
SENSITIVE_SUFFIXES = frozenset(
	{".pem", ".pfx", ".p12", ".key", ".keystore", ".kdb", ".mobileprovision"}
)
# Narrow: do not block every config.json in the tree (Envy has many).
SENSITIVE_PATH_MARKERS = (
	"/.ssh/",
	"\\.ssh\\",
	"/secrets/",
	"\\secrets\\",
	"/credentials/",
	"\\credentials\\",
)


def deny(user_message: str, agent_message: str) -> None:
	print(
		json.dumps(
			{
				"permission": "deny",
				"user_message": user_message,
				"agent_message": agent_message,
			}
		)
	)


def allow() -> None:
	print(json.dumps({"permission": "allow"}))


def sensitive(path: str) -> bool:
	p = Path(path)
	base = p.name.casefold()
	norm = path.replace("\\", "/").casefold()

	if base in SAFE_ENV:
		return False
	if base == ".env" or base.startswith(".env."):
		return True
	if any(base.endswith(suf) for suf in SENSITIVE_SUFFIXES):
		return True
	if base in {"id_rsa", "id_ed25519", "credentials", "credentials.json"}:
		return True
	if base == "config.json" and any(m in norm for m in SENSITIVE_PATH_MARKERS):
		return True
	if any(m in norm for m in SENSITIVE_PATH_MARKERS) and base in SENSITIVE_NAMES:
		return True
	return False


def main() -> int:
	try:
		payload = json.load(sys.stdin)
	except json.JSONDecodeError:
		deny(
			"Blocked file read because hook input was malformed.",
			"Retry with a valid beforeReadFile payload.",
		)
		return 0

	file_path = payload.get("file_path")
	if not isinstance(file_path, str) or not file_path.strip():
		deny(
			"Blocked file read because the path was missing.",
			"Provide a valid file path.",
		)
		return 0

	if sensitive(file_path):
		base = Path(file_path).name
		deny(
			f"Blocked reading sensitive file: {base}",
			f"Do not read or exfiltrate `{base}`. Prefer a committed sample (e.g. `.env.example`) or a redacted snippet.",
		)
		return 0

	content = payload.get("content")
	if isinstance(content, str) and len(content) > MAX_CONTENT_CHARS:
		deny(
			"Blocked reading very large file content.",
			"Prefer a narrow range or summarize structure instead of loading the whole file.",
		)
		return 0

	allow()
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
