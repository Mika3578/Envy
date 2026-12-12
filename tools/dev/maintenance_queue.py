#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rank open Envy work for triage. No GitHub writes or merge decisions."""

import argparse
from collections import defaultdict
import json
import re
import subprocess
import sys

COMMON = "number title body labels(first:50){nodes{name}}"
PR_FIELDS = """
headRefName headRefOid baseRefName isDraft mergeable
files(first:100){pageInfo{hasNextPage} nodes{path}}
reviewThreads(first:100){pageInfo{hasNextPage} nodes{isResolved}}
commits(last:1){nodes{commit{oid statusCheckRollup{state}}}}
"""
REFERENCE = re.compile(
    r"\b(fixes|closes|resolves|related to|depends on|blocked by)\s*(?::\s*)?#([0-9]{1,10})\b", re.I
)
PRIORITY = re.compile(r"(?:priority:\s*)?p([0-5])", re.I)


def query(collection, cursor):
    size, fields = (8, PR_FIELDS) if collection == "pullRequests" else (50, "")
    document = f"""
    query($cursor:String){{
      repository(owner:"Mika3578",name:"Envy"){{
        {collection}(states:OPEN,first:{size},after:$cursor,orderBy:{{field:CREATED_AT,direction:DESC}}){{
          pageInfo{{hasNextPage endCursor}} nodes{{{COMMON} {fields}}}
        }}
      }}
    }}"""
    command = ["gh", "api", "graphql", "-f", f"query={document}"]
    if cursor:
        command.extend(["-f", f"cursor={cursor}"])
    result = json.loads(subprocess.check_output(command))
    if result.get("errors"):
        raise ValueError("Incomplete GitHub response")
    return result["data"]["repository"]


def pages(collection):
    cursor = None
    while True:
        page = query(collection, cursor)[collection]
        yield from page["nodes"]
        info = page["pageInfo"]
        if not info["hasNextPage"]:
            return
        if not info["endCursor"] or info["endCursor"] == cursor:
            raise ValueError("Pagination did not advance")
        cursor = info["endCursor"]


def live_items():
    # A missing local ref (e.g. a fork) is unknown, never zero commits behind.
    develop = subprocess.check_output(["git", "rev-parse", "origin/develop"], text=True).strip()
    for item in pages("pullRequests"):
        head = item["headRefOid"]
        if not re.fullmatch(r"[a-f0-9]{40}", head):
            raise ValueError("Invalid head SHA")
        count = subprocess.run(["git", "rev-list", "--count", f"{head}..{develop}"],
                               text=True, capture_output=True, check=False)
        item["behind"] = int(count.stdout) if count.returncode == 0 else None
        item["develop"] = develop
        yield item
    yield from pages("issues")


def check_state(item):
    commits = item["commits"]["nodes"]
    if commits:
        commit = commits[-1]["commit"]
        if commit["oid"] == item["headRefOid"] and commit.get("statusCheckRollup"):
            return commit["statusCheckRollup"]["state"]
    return "UNKNOWN"


def relationships(items):
    branches = {i["headRefName"]: i["number"] for i in items if "headRefName" in i}
    dependencies, related, files = defaultdict(set), defaultdict(set), defaultdict(set)
    numbers = {i["number"] for i in items}
    for item in items:
        number = item["number"]
        base = item.get("baseRefName")
        if base in branches and base != "develop":
            dependencies[number].add(branches[base])
        for path in item.get("files", {}).get("nodes", []):
            files[path["path"]].add(number)
        for verb, ref in REFERENCE.findall(item.get("body") or ""):
            target = int(ref)
            if target == number or target not in numbers:
                continue
            related[number].add(target)
            if verb.lower() in ("depends on", "blocked by"):
                dependencies[number].add(target)
            elif "headRefOid" in item and verb.lower() in ("fixes", "closes", "resolves"):
                dependencies[target].add(number)
    overlaps = defaultdict(set)
    for group in files.values():
        for number in group:
            overlaps[number].update(group - {number})
    return dependencies, related, overlaps


def plain(value):
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())


def pr_details(item):
    threads = item["reviewThreads"]
    count = sum(not t["isResolved"] for t in threads["nodes"])
    more = threads.get("pageInfo", {}).get("hasNextPage")
    state = check_state(item)
    details = dict(kind="PR", head=item["headRefOid"], branch=plain(item["headRefName"]),
                   base=plain(item["baseRefName"]), draft=item["isDraft"], checks=state,
                   mergeable=item["mergeable"], behind=item["behind"], develop=item.get("develop"),
                   threads=str(count) + ("+" if more else ""),
                   files_truncated=item["files"].get("pageInfo", {}).get("hasNextPage", False))
    weights = {"existing PR": 100}
    if count:
        weights["open threads"] = 10
    if state in ("ERROR", "FAILURE"):
        weights["inspect non-green rollup"] = 12
    if item["mergeable"] == "CONFLICTING":
        weights["resolve conflicts"] = 8
    elif item["mergeable"] == "MERGEABLE" and not item["isDraft"] and state == "SUCCESS":
        weights["review phase, green rollup"] = 6
    if item["behind"]:
        weights["base update"] = -min(item["behind"], 5)
    if len(item["files"]["nodes"]) > 20:
        weights["large diff"] = -4
    return details, weights


def rank(items, owners=None):
    dependencies, related, overlaps = relationships(items)
    rows = []
    for item in items:
        n = item["number"]
        labels = {label["name"].lower() for label in item["labels"]["nodes"]}
        priority = min((int(m[1]) for label in labels if (m := PRIORITY.fullmatch(label))), default=3)
        weights = {f"P{priority}": (5 - priority) * 5}
        blockers = sorted(labels & {"needs-human", "blocked", "status: blocked", "status: triage-already-fixed"})
        if owners and n in owners:
            blockers.append("owned by " + plain(owners[n]))
        blockers.extend(f"wait for #{dep}" for dep in sorted(dependencies[n]))
        security = bool(labels & {"security", "type: security", "severity: critical"})
        if priority == 0 and security:
            weights["P0 security"] = 150
        if labels & {"bug", "regression", "area: privacy", "interoperability", "severity: high"}:
            weights["impact label"] = 5
        if re.search(r"\b(reproduced|reproduction|regression test)\b", item.get("body") or "", re.I):
            weights["evidence mentioned"] = 2
        row = dict(number=n, title=plain(item["title"]), related=sorted(related[n]),
                   overlaps=sorted(overlaps[n]), kind="issue")
        if "headRefOid" in item:
            details, bonuses = pr_details(item)
            row.update(details)
            weights.update(bonuses)
        row.update(score=sum(weights.values()), reason=", ".join(weights),
                   weights=weights, blocked=", ".join(blockers))
        rows.append(row)
    return sorted(rows, key=lambda row: (bool(row["blocked"]), -row["score"], row["number"]))


def render(row):
    state = "HOLD " + row["blocked"] if row["blocked"] else "inspect"
    detail = ""
    if row["kind"] == "PR":
        detail = (f" {row['head']} {row['branch']} -> {row['base']} "
                  f"{'Draft' if row['draft'] else 'Ready'} {row['checks']} {row['mergeable']} "
                  f"behind={row['behind']} threads={row['threads']}")
    return (f"{row['score']:3} {state} {row['kind']} #{row['number']}{detail} "
            f"{row['title']} [{row['reason']}] related={row['related']} overlaps={row['overlaps']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--live", action="store_true", help="read GitHub with gh and local origin/develop")
    source.add_argument("--stdin", action="store_true", help="read an offline JSON item array from standard input")
    parser.add_argument("--owner", action="append", default=[], metavar="NUMBER=SESSION")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    owners = {}
    for value in args.owner:
        number, _, session = value.partition("=")
        if not number.isdecimal() or not plain(session):
            parser.error("--owner requires NUMBER=SESSION")
        owners[int(number)] = session
    items = list(live_items()) if args.live else json.load(sys.stdin)
    if len({item["number"] for item in items}) != len(items):
        parser.error("Duplicate numbers in snapshot, refresh the queue")
    rows = rank(items, owners)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        sys.stdout.reconfigure(errors="backslashreplace")
        print("Advisory triage only. A successful rollup can include deferred builds.")
        active = sum(row["kind"] == "PR" for row in rows)
        if active >= 5:
            print(f"{active} open PRs including automation. Check the development PR budget before starting work.")
        for row in rows:
            print(render(row))


if __name__ == "__main__":
    main()
