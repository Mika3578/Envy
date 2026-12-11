#!/usr/bin/env python3
"""Local self-test for Envy Cursor hooks (no Cursor runtime required)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parent
ROOT = HOOKS.parents[1]


def run_hook(script: str, payload: dict) -> dict:
	proc = subprocess.run(
		[sys.executable, str(HOOKS / script)],
		input=json.dumps(payload),
		text=True,
		capture_output=True,
		cwd=str(ROOT),
		check=False,
	)
	if proc.returncode != 0:
		raise SystemExit(f"{script} exited {proc.returncode}: {proc.stderr}")
	return json.loads(proc.stdout)


def expect(script: str, payload: dict, permission: str, label: str) -> None:
	got = run_hook(script, payload)["permission"]
	if got != permission:
		raise SystemExit(f"FAIL {label}: expected {permission}, got {got}")
	print(f"OK  {label}")


def main() -> int:
	shell = "guard-shell.py"
	read = "guard-read.py"

	expect(shell, {"command": "git status"}, "allow", "git status")
	expect(shell, {"command": "git push -u origin HEAD"}, "allow", "push HEAD")
	expect(
		shell,
		{"command": "git push -u origin HEAD && gh pr create --base develop --body develop"},
		"allow",
		"compound push+pr",
	)
	expect(shell, {"command": "git push origin develop"}, "deny", "push develop")
	expect(shell, {"command": "git push --force origin main"}, "deny", "force main")
	expect(shell, {"command": "git commit --no-verify -m x"}, "deny", "no-verify")
	expect(shell, {"command": "rm -rf /"}, "deny", "rm root")
	expect(shell, {"command": "gh pr create --base develop"}, "allow", "gh pr create")

	expect(read, {"file_path": "README.md"}, "allow", "readme")
	expect(read, {"file_path": ".env"}, "deny", ".env")
	expect(read, {"file_path": ".env.example"}, "allow", ".env.example")
	expect(read, {"file_path": "id_rsa"}, "deny", "id_rsa")
	print("All hook self-tests passed.")
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
