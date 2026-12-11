#!/usr/bin/env python3
"""Inspect an ordered set of pull requests for manual squash merges.

  plan      report readiness for each PR in --order
  ready     alias of plan
  gate      check applicable runtime evidence in advisory CI
  attest    print a runtime evidence comment for the maintainer to post
  patch-id  print the fingerprint of the current pull request diff
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLASSIFIER = ROOT / ".github" / "scripts" / "classify-changes.sh"
ATTEST_MARKER = "<!-- merge-train-attestation -->"
ATTEST_LINE = re.compile(r"^Runtime-(validated|not-needed|failed):[ \t]*([0-9a-f]{40})[ \t]*$", re.MULTILINE)
KIND_LINE = re.compile(r"^Evidence-kind:[ \t]*(human|automated)[ \t]*$", re.MULTILINE)
MIN_GIT_FOR_VERBATIM = (2, 40, 0)
WINDOWS_BUILD_CONTEXTS = ("Build x64 Release", "Build Win32 Release")
# Mergeable states that do not hide a required failure; required and
# non-required checks are verified separately below.
MERGEABLE_STATES = {"clean", "unstable", "has_hooks"}
FAILED_CONCLUSIONS = {"failure", "timed_out", "action_required", "startup_failure", "stale"}
# GitHub counts these as satisfying a required context; Windows builds must succeed.
PASSING_CONCLUSIONS = {"success", "neutral", "skipped"}
REPO = "Mika3578/Envy"
REPO_URL = f"https://github.com/{REPO}.git"
BASE = "develop"
SHA = re.compile(r"[0-9a-f]{40}")

# Governance paths require the maintainer to review the final diff.
GOVERNANCE_FILES = {
    "AGENTS.md", "CLAUDE.md", "MODERNIZATION.md", ".clinerules", ".windsurfrules",
    ".aider.conf.yml", ".coderabbit.yaml", ".cursorrules", ".github/settings.yml",
    ".github/CODEOWNERS", ".github/dependabot.yml", ".github/copilot-instructions.md",
    ".github/pull_request_template.md",
}
GOVERNANCE_PREFIXES = (
    ".agents/", ".claude/", ".cursor/", ".continue/", ".gemini/", ".codex/",
    ".github/scripts/", ".github/rulesets/", ".github/skills/", ".github/workflows/",
    ".github/instructions/",
)


class TrainError(RuntimeError):
    """A gate or API failure that stops the train."""


# --------------------------------------------------------------------------
# Pure helpers (covered by merge-train.selftest.py)
# --------------------------------------------------------------------------

def is_governance_path(path: str) -> bool:
    return path in GOVERNANCE_FILES or path.startswith(GOVERNANCE_PREFIXES)



def collect_change_paths(items: list[dict]) -> list[str]:
    """Return current and previous paths so renames cannot under-tier a PR."""
    paths: list[str] = []
    for item in items:
        paths.append(item["filename"])
        previous = item.get("previous_filename")
        if previous:
            paths.append(previous)
    return paths


def attestation_fields(body: str, prefix: str) -> list[str]:
    """Collect stripped values of lines that start with prefix."""
    values = []
    for line in body.splitlines():
        if line.startswith(prefix):
            values.append(line[len(prefix):].strip())
    return values


def parse_attestation(body: str) -> dict | None:
    """Parse one attestation comment body into fields, or None if incomplete."""
    if ATTEST_MARKER not in body:
        return None
    kinds = ATTEST_LINE.findall(body)
    if not kinds:
        return None
    verdict, patch_id = kinds[-1]
    kinds_of_evidence = KIND_LINE.findall(body)
    fields = {
        label: attestation_fields(body, prefix)
        for label, prefix in (
            ("head", "Head:"), ("base", "Base:"), ("built", "Built:"),
            ("provenance", "Provenance:"), ("evidence", "Evidence:"),
        )
    }
    if len(kinds) != 1 or len(kinds_of_evidence) != 1:
        return None
    if any(len(values) > 1 for values in fields.values()):
        return None
    return {
        "verdict": verdict,
        "patch_id": patch_id,
        "evidence_kind": kinds_of_evidence[0],
        **{label: values[0] if values else "" for label, values in fields.items()},
    }


def find_bash(windows: bool = os.name == "nt") -> str:
    """The bash that runs classify-changes.sh.

    On Windows, CreateProcess looks in System32 before PATH, and
    System32\\bash.exe is the WSL launcher, which cannot run a Windows path.
    Use the bash of Git for Windows (next to the git that runs here), else a
    bash on PATH outside System32.
    """
    if not windows:
        return "bash"
    candidates = []
    try:
        exec_path = git("--exec-path").strip()
    except (OSError, subprocess.CalledProcessError):
        exec_path = ""  # no usable git here: rely on PATH below
    parents = Path(exec_path).parents if exec_path else []
    if len(parents) > 2:
        git_root = parents[2]  # <Git>/mingw64/libexec/git-core -> <Git>
        candidates += [git_root / "bin" / "bash.exe", git_root / "usr" / "bin" / "bash.exe"]
    on_path = shutil.which("bash")
    if on_path:
        candidates.append(Path(on_path))
    system32 = os.path.normcase(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"))
    for candidate in candidates:
        if candidate.is_file() and os.path.normcase(str(candidate.parent)) != system32:
            return str(candidate)
    raise TrainError("bash from Git for Windows not found: install Git for Windows or put its bin folder on PATH")


def classify_risk(files: list[str]) -> str:
    """Return classify-changes.sh risk_level: low, normal or high."""
    env = dict(os.environ, CLASSIFY_EVENT="pull_request", CLASSIFY_FILES="\n".join(files))
    env.pop("GITHUB_OUTPUT", None)
    out = subprocess.run([find_bash(), str(CLASSIFIER)], env=env, capture_output=True, text=True, encoding="utf-8",
                         errors="replace", check=True).stdout
    levels = re.findall(r"^risk_level=(\w+)$", out, re.MULTILINE)
    if not levels:
        raise TrainError("classify-changes.sh did not report risk_level")
    return levels[-1]


def tier_for(files: list[str], risk_level: str | None = None) -> str:
    """Map changed paths to the AGENTS.md risk tier: L, M, H or G."""
    if any(is_governance_path(f) for f in files):
        return "G"
    level = risk_level if risk_level is not None else classify_risk(files)
    return {"low": "L", "normal": "M", "high": "H"}.get(level, "H")


def parse_squash_summary(body: str | None) -> str:
    """Build the squash commit message from the PR's Squash Commit Summary section.

    Keeps the issue reference and the filled bullets; drops template guidance,
    empty template bullets and checkboxes. Raises TrainError when the section is
    missing or holds no filled bullet, or more than five.
    """
    text = re.sub(r"<!--.*?-->", "", body or "", flags=re.DOTALL)
    section: list[str] | None = None
    for raw in text.splitlines():
        if raw.startswith("## "):
            if section is not None:
                break
            if raw[3:].strip() == "Squash Commit Summary":
                section = []
        elif section is not None:
            section.append(raw)
    if section is None:
        raise TrainError("PR body has no '## Squash Commit Summary' section")
    issue = None
    bullets: list[str] = []
    for raw in section:
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("Issue reference:"):
            value = stripped[len("Issue reference:"):].replace("`", "").strip().rstrip(".")
            if re.fullmatch(r"(Fixes|Closes|Related to) #\d+(, #\d+)*", value):
                issue = value + "."
            continue
        if re.fullmatch(r"(Fixes|Closes|Related to) #\d+(, #\d+)*\.?", stripped):
            issue = stripped.rstrip(".") + "."
            continue
        if stripped.startswith("- "):
            if stripped.startswith(("- [ ]", "- [x]", "- [X]")):
                continue
            if re.fullmatch(r"- [^:]+:\s*", stripped):
                continue  # Empty template bullet such as "- Root problem:"
            bullets.append(stripped)
        elif bullets and line.startswith((" ", "\t")) and stripped:
            bullets[-1] += " " + stripped
    if not bullets:
        raise TrainError("Squash Commit Summary has no filled bullet")
    if len(bullets) > 5:
        raise TrainError(f"Squash Commit Summary has {len(bullets)} bullets; at most 5")
    return "\n".join(([issue, ""] if issue else []) + bullets)


def attestation_state(comments: list[dict], patch_id: str, trusted: set[str],
                      head: str, base: str) -> str | None:
    """Return the last applicable verdict for the exact head, base and diff."""
    verdict = None
    for comment in comments:
        login = (comment.get("user") or {}).get("login", "")
        if login not in trusted:
            continue
        parsed = parse_attestation(comment.get("body") or "")
        if not parsed or (parsed["patch_id"], parsed["head"], parsed["base"]) != (patch_id, head, base):
            continue
        if not parsed["evidence"]:
            continue
        if parsed["verdict"] == "validated" and (
            not SHA.fullmatch(parsed["built"]) or not parsed["provenance"]
        ):
            continue
        verdict = parsed["verdict"]
    return verdict


@dataclass
class Facts:
    number: int
    title: str = ""
    head: str = ""
    base: str = ""
    state: str = "open"
    draft: bool = False
    base_ref: str = "develop"
    same_repo: bool = True
    tier: str = "M"
    summary_error: str | None = None
    attestation: str | None = None
    unresolved_threads: int = 0
    behind_by: int = 0
    required: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)  # context -> pending|success|<conclusion>|missing
    windows_builds: dict[str, bool] = field(default_factory=dict)
    other_failures: list[str] = field(default_factory=list)
    mergeable_state: str = "clean"


@dataclass
class Verdict:
    action: str  # candidate, update, wait, skip, block
    reasons: list[str]


def evaluate(f: Facts, base: str = "develop") -> Verdict:
    """Decide the next train action for one PR from gathered facts."""
    if f.state != "open":
        return Verdict("block", [f"PR is {f.state}"])
    if f.draft:
        return Verdict("block", ["PR is a Draft"])
    if f.base_ref != base:
        return Verdict("block", [f"base is {f.base_ref}, not {base}"])
    if not f.same_repo:
        return Verdict("block", ["head is in a fork; the maintainer merges it"])
    if f.tier == "G":
        return Verdict("skip", ["governance paths (tier G): the maintainer merges it"])
    blockers = []
    if f.summary_error:
        blockers.append(f.summary_error)
    if f.behind_by > 0:
        return Verdict("update", [f"{f.behind_by} commit(s) behind {base}"])
    if f.tier in ("M", "H") and f.attestation not in ("validated", "not-needed"):
        state = f.attestation or "missing"
        blockers.append(f"runtime attestation for the current diff is {state} (tier {f.tier})")
    if f.unresolved_threads:
        blockers.append(f"{f.unresolved_threads} unresolved review thread(s)")
    if blockers:
        return Verdict("block", blockers)
    pending = [c for c in f.required if f.checks.get(c, "missing") in ("pending", "missing")]
    failed = [f"{c}={f.checks[c]}" for c in f.required
              if f.checks.get(c, "missing") not in PASSING_CONCLUSIONS | {"pending", "missing"}
              or (c in WINDOWS_BUILD_CONTEXTS and f.checks.get(c) in ("neutral", "skipped"))]
    if failed:
        return Verdict("block", ["required check failed: " + ", ".join(failed)])
    if pending:
        return Verdict("wait", ["required check pending: " + ", ".join(pending)])
    deferred = [c for c in WINDOWS_BUILD_CONTEXTS if c in f.required and not f.windows_builds.get(c)]
    if deferred:
        return Verdict("block", ["no real Windows build on the head (Draft deferral): " + ", ".join(deferred)])
    if f.other_failures:
        return Verdict("block", ["non-required check failed: " + ", ".join(f.other_failures)])
    if f.mergeable_state not in MERGEABLE_STATES:
        return Verdict("block", [f"GitHub mergeable_state is {f.mergeable_state}"])
    return Verdict("candidate", ["technical checks verified; maintainer review and native rules still apply"])


# --------------------------------------------------------------------------
# GitHub and git access
# --------------------------------------------------------------------------

def object_id(value: object) -> str:
    """Return a validated 40-hex git object name; the int round trip pins the format."""
    text = str(value)
    if not SHA.fullmatch(text):
        raise TrainError(f"unexpected object name {text[:60]!r}")
    return f"{int(text, 16):040x}"


class GitHub:
    repo = REPO

    def api(self, path: str) -> object:
        if path.startswith("-"):
            raise TrainError(f"refusing API path {path!r}")
        cmd = ["gh", "api", "-X", "GET", "-H", "Accept: application/vnd.github+json", f"repos/{REPO}/{path}"]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise TrainError(f"gh api GET {path} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return json.loads(proc.stdout) if proc.stdout.strip() else None

    def paged(self, path: str, key: str | None = None) -> list:
        items, page = [], 1
        sep = "&" if "?" in path else "?"
        while True:
            data = self.api(f"{path}{sep}per_page=100&page={page}")
            chunk = data.get(key, []) if key else data
            items += chunk
            if len(chunk) < 100:
                return items
            page += 1

    def unresolved_threads(self, number: int) -> int:
        owner, name = REPO.split("/")
        number = int(number)
        query = ("query($o:String!,$n:String!,$p:Int!){repository(owner:$o,name:$n){pullRequest(number:$p)"
                 "{reviewThreads(first:100){totalCount nodes{isResolved}}}}}")
        proc = subprocess.run(["gh", "api", "graphql", "-f", f"query={query}", "-f", f"o={owner}",
                               "-f", f"n={name}", "-F", f"p={number:d}"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise TrainError(f"cannot read review threads of #{number}: {proc.stderr.strip()}")
        threads = json.loads(proc.stdout)["data"]["repository"]["pullRequest"]["reviewThreads"]
        if threads["totalCount"] > len(threads["nodes"]):
            raise TrainError(f"#{number} has more than 100 review threads; check them by hand")
        return sum(1 for t in threads["nodes"] if not t["isResolved"])

    def required_contexts(self) -> list[str]:
        """Required context names; also records in self.issuers the app each one is pinned to."""
        rules = self.api(f"rules/branches/{BASE}")
        self.issuers: dict[str, set] = {}
        for rule in rules or []:
            if rule.get("type") == "required_status_checks":
                for c in rule["parameters"]["required_status_checks"]:
                    self.issuers.setdefault(c["context"], set()).add(c.get("integration_id"))
        if not self.issuers:
            raise TrainError(f"no required status checks found for {BASE}")
        return sorted(self.issuers)


def git(*args: str, cwd: Path = ROOT) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=True).stdout


def diff_patch_id(base_ref: str, head_ref: str, cwd: Path = ROOT) -> str:
    """Fingerprint the PR's own diff (merge-base to head), stable across develop merges.

    `diff-tree` is plumbing, so local diff settings (prefixes, context, rename
    detection, algorithm, external tools) do not change the bytes; the settings
    it still reads are pinned to Git's defaults. `--text`, `--no-textconv`,
    `--no-ext-diff` and an explicit algorithm make local Git attributes inert:
    `binary` or `-diff` in `core.attributesFile` or `.git/info/attributes`, or a
    diff driver's `binary` or `algorithm`. The ID equals that of a default
    `git diff --text`, whatever the operator's configuration.
    """
    merge_base = git("merge-base", base_ref, head_ref, cwd=cwd).strip()
    pinned = ("-c", "core.quotePath=true", "-c", "diff.suppressBlankEmpty=false", "-c", "diff.renameLimit=1000")
    inert = ("--text", "--no-textconv", "--no-ext-diff", "--diff-algorithm=myers")
    diff = subprocess.run(["git", "-C", str(cwd), *pinned, "diff-tree", "-r", "-p", "-M", *inert,
                           "--full-index", merge_base, head_ref], capture_output=True, check=True).stdout
    if not diff:
        raise TrainError("the PR has an empty diff against its base")
    # --verbatim keeps whitespace: `"a b"` and `"ab"` are different programs (Git 2.40+).
    out = subprocess.run(["git", "patch-id", "--verbatim"], input=diff, capture_output=True, check=True).stdout
    return out.decode().split()[0]


def fetch_source() -> str:
    """Use origin when it is this repository (keeps partial-clone settings), else the public URL."""
    try:
        url = git("remote", "get-url", "origin").strip()
    except subprocess.CalledProcessError:
        return REPO_URL
    normalized = url.removesuffix(".git").rstrip("/").lower()
    return "origin" if normalized.endswith(("github.com/" + REPO.lower(), "github.com:" + REPO.lower())) else REPO_URL


def pr_patch_id(number: int, head_sha: str, base_sha: str) -> str:
    number = int(number)
    head_sha, base_sha = object_id(head_sha), object_id(base_sha)
    pr_ref, base_ref = f"refs/merge-train/pr-{number:d}", f"refs/merge-train/base-{number:d}"
    git("fetch", "-q", "--no-tags", fetch_source(), f"+refs/pull/{number:d}/head:{pr_ref}",
        f"+refs/heads/{BASE}:{base_ref}")
    fetched_head, fetched_base = git("rev-parse", pr_ref, base_ref).splitlines()
    if (fetched_head, fetched_base) != (head_sha, base_sha):
        raise TrainError(f"#{number}: PR head or develop moved while reading the diff; rerun the check")
    return diff_patch_id(base_sha, head_sha)


# --------------------------------------------------------------------------
# Fact gathering
# --------------------------------------------------------------------------

def check_states(gh: GitHub, sha: str, required: list[str]) -> tuple[dict, dict, list]:
    """Latest result per check name on sha, Windows-runner proof, non-required failures.

    A required context pinned to an app (integration_id in the ruleset) counts
    only check runs from that app, as GitHub does; a same-named run from
    another app is reported when it failed, and a commit status cannot stand
    in for it.
    """
    sha = object_id(sha)
    issuers = getattr(gh, "issuers", {})
    latest: dict[str, dict] = {}
    other: list[str] = []
    for run in gh.paged(f"commits/{sha}/check-runs", "check_runs"):
        pinned = issuers.get(run["name"], {None})
        app = run.get("app") or {}
        if None not in pinned and app.get("id") not in pinned:
            if run["status"] == "completed" and run["conclusion"] in FAILED_CONCLUSIONS:
                other.append(f"{run['name']} ({app.get('slug', 'unknown app')})={run['conclusion']}")
            continue
        prev = latest.get(run["name"])
        if prev is None or (run.get("started_at") or "") >= (prev.get("started_at") or ""):
            latest[run["name"]] = run
    statuses = {s["context"]: s["state"] for s in reversed(gh.api(f"commits/{sha}/statuses?per_page=100") or [])}
    checks, windows = {}, {}
    for name, run in latest.items():
        state = "pending" if run["status"] != "completed" else run["conclusion"]
        if name in required:
            checks[name] = state
            if name in WINDOWS_BUILD_CONTEXTS and state == "success":
                job = gh.api(f"actions/jobs/{int(run['id']):d}")
                windows[name] = any(str(label).startswith("windows") for label in job.get("labels", []))
        elif state in FAILED_CONCLUSIONS:
            other.append(f"{name}={state}")
    for name, state in statuses.items():
        if name in required and name not in checks:
            if None in issuers.get(name, {None}):
                checks[name] = {"pending": "pending", "success": "success"}.get(state, state)
        elif name not in required and state in ("failure", "error"):
            other.append(f"{name}={state}")
    return checks, windows, sorted(other)


def gather(gh: GitHub, number: int, required: list[str], trusted: set[str]) -> Facts:
    number = int(number)
    pr = gh.api(f"pulls/{number:d}")
    files = collect_change_paths(gh.paged(f"pulls/{number:d}/files"))
    facts = Facts(number=number, title=pr["title"], state=pr["state"], draft=pr["draft"],
                  base_ref=pr["base"]["ref"],
                  same_repo=(pr["head"].get("repo") or {}).get("full_name") == REPO,
                  tier=tier_for(files), mergeable_state=pr.get("mergeable_state") or "unknown")
    try:
        parse_squash_summary(pr.get("body"))
    except TrainError as exc:
        facts.summary_error = str(exc)
    if facts.state != "open" or facts.tier == "G" or facts.base_ref != BASE or facts.draft:
        return facts
    facts.head = object_id(pr["head"]["sha"])
    facts.base = object_id(pr["base"]["sha"])
    facts.behind_by = gh.api(f"compare/{facts.base}...{facts.head}")["behind_by"]
    if facts.behind_by:
        return facts
    if facts.tier in ("M", "H"):
        comments = gh.paged(f"issues/{number:d}/comments")
        facts.attestation = attestation_state(
            comments, pr_patch_id(number, facts.head, facts.base), trusted, facts.head, facts.base)
    facts.unresolved_threads = gh.unresolved_threads(number)
    facts.required = required
    facts.checks, facts.windows_builds, facts.other_failures = check_states(gh, facts.head, required)
    current = gh.api(f"pulls/{number:d}")
    if (current["head"]["sha"], current["base"]["sha"], current["draft"], current["state"]) != (
        facts.head, facts.base, facts.draft, facts.state
    ):
        raise TrainError(f"#{number}: PR changed while gathering checks; rerun the plan")
    return facts


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def trusted_authors(args) -> set[str]:
    names = args.trusted or os.environ.get("MERGE_TRAIN_TRUSTED", "")
    trusted = {n.strip() for n in names.split(",") if n.strip()}
    return trusted or {REPO.split("/")[0]}


def report(facts: Facts, verdict: Verdict) -> None:
    identity = f" [head {facts.head}, base {facts.base}]" if facts.head else ""
    print(f"#{facts.number} tier {facts.tier} -> {verdict.action.upper()}: {'; '.join(verdict.reasons)}"
          f"  [{facts.title}]{identity}")


def cmd_train(args) -> int:
    gh = GitHub()
    trusted = trusted_authors(args)
    required = gh.required_contexts()
    print(f"Required contexts on {BASE}: {', '.join(required)}")
    for number in args.order:
        facts = gather(gh, number, required, trusted)
        report(facts, evaluate(facts, BASE))
    return 0


def cmd_gate(args) -> int:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pr = event["pull_request"]
    number = int(pr["number"])
    if pr.get("draft"):
        print("::notice::NOT_RUN: runtime evidence is evaluated again when the Draft becomes Ready.")
        return 0
    if os.environ.get("GITHUB_REPOSITORY") != REPO or pr["base"]["ref"] != BASE:
        print(f"::notice::Not a pull request to {REPO}:{BASE}; nothing to gate.")
        return 0
    gh = GitHub()
    # Include previous_filename so a rename away from a high/governance path
    # cannot under-tier the advisory gate.
    tier = tier_for(collect_change_paths(gh.paged(f"pulls/{number:d}/files")))
    if tier in ("L", "G"):
        print(f"::notice::Tier {tier}: no runtime attestation required"
              + (" (governance paths: maintainer review)" if tier == "G" else "")
              + (" (docs/tooling: not-needed is justified in D-029)" if tier == "L" else ""))
        return 0
    head = object_id(pr["head"]["sha"])
    base = object_id(pr["base"]["sha"])
    patch_id = pr_patch_id(number, head, base)
    state = attestation_state(
        gh.paged(f"issues/{number:d}/comments"), patch_id, trusted_authors(args),
        head, base)
    if state in ("validated", "not-needed"):
        print(f"Tier {tier}: runtime {state} for patch-id {patch_id}, head {head}, base {base}.")
        return 0
    print(f"::error::Tier {tier}: no coherent runtime attestation for patch-id {patch_id} "
          f"(state: {state or 'missing'}). Missing, stale, head/base-mismatched, or incomplete "
          f"evidence is rejected. After the runtime test: python3 .github/scripts/merge-train.py "
          f"attest --pr {number} --result validated --evidence-kind human "
          f"--head {head} --base {base} --built '<built commit SHA>' "
          f"--provenance '<artifact or job URL>' --evidence '<what was run>'")
    return 1


def cmd_attest(args) -> int:
    number = args.pr
    pr = GitHub().api(f"pulls/{number:d}")
    head, base = object_id(args.head), object_id(args.base)
    built = object_id(args.built) if args.built else ""
    if pr["state"] != "open" or pr["base"]["ref"] != BASE:
        raise TrainError("runtime evidence applies to open pull requests targeting develop")
    if (head, base) != (pr["head"]["sha"], pr["base"]["sha"]):
        raise TrainError("tested head and base must match the current pull request")
    fields = (args.provenance, args.evidence)
    if any(len(value.splitlines()) > 1 or "\n" in value or "\r" in value for value in fields):
        raise TrainError("provenance and evidence must each fit on one line")
    if not args.evidence.strip():
        raise TrainError("evidence must describe what was run or why runtime is not needed")
    if args.result == "validated" and (not built or not args.provenance.strip()):
        raise TrainError("validated evidence requires the built commit and an artifact or job reference")
    patch_id = pr_patch_id(number, head, base)
    print(
        f"{ATTEST_MARKER}\n"
        f"Runtime-{args.result}: {patch_id}\n\n"
        f"Head: {head}\n"
        f"Base: {base}\n"
        f"Built: {built}\n"
        f"Evidence-kind: {args.evidence_kind}\n"
        f"Provenance: {args.provenance}\n"
        f"Evidence: {args.evidence}"
    )
    return 0


def cmd_patch_id(args) -> int:
    pr = GitHub().api(f"pulls/{args.pr:d}")
    if pr["base"]["ref"] != BASE:
        raise TrainError("patch-id applies to a pull request targeting develop")
    print(pr_patch_id(args.pr, pr["head"]["sha"], pr["base"]["sha"]))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--trusted", help="comma-separated logins allowed to attest (default: repo owner)")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "ready"):
        p = sub.add_parser(name, parents=[common])
        p.add_argument("--order", required=True, type=lambda s: [int(x.strip().lstrip("#")) for x in s.split(",") if x.strip()],
                       help="PR numbers in merge order, e.g. 639,564,548")
    sub.add_parser("gate", parents=[common])
    p = sub.add_parser("attest", parents=[common])
    p.add_argument("--pr", type=int, required=True)
    p.add_argument("--head", required=True, help="PR head SHA from the tested artifact")
    p.add_argument("--base", required=True, help="base SHA from the tested artifact")
    p.add_argument("--built", help="commit SHA actually built; required for a validated result")
    p.add_argument("--result", choices=("validated", "not-needed", "failed"), required=True)
    p.add_argument("--evidence-kind", choices=("human", "automated"), required=True,
                   help="human declaration versus automated proof")
    p.add_argument("--provenance", default="",
                   help="artifact, job, or commit URL that ties the proof to the tested head")
    p.add_argument("--evidence", required=True, help="what was run, on which build, and the outcome")
    p = sub.add_parser("patch-id", parents=[common])
    p.add_argument("--pr", type=int, required=True)
    commands = {"plan": cmd_train, "ready": cmd_train, "gate": cmd_gate,
                "attest": cmd_attest, "patch-id": cmd_patch_id}
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] not in commands and argv[0] not in ("-h", "--help"):
        parser.error(f"the command comes first: merge-train.py {{{','.join(commands)}}} [options]")
    args = parser.parse_args(argv)
    try:
        return commands[args.command](args)
    except (TrainError, subprocess.CalledProcessError) as exc:
        detail = exc.stderr if isinstance(exc, subprocess.CalledProcessError) and exc.stderr else ""
        print(f"::error::merge-train: {exc} {detail}".strip(), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
