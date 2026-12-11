# Advisory quality evidence evaluator

The evaluator reads an offline JSON snapshot of check results. It has no
workflow or ruleset integration. [The advisory planner in #678](https://github.com/Mika3578/Envy/pull/678)
owns pull request readiness and runtime attestations. Protect develop owns
the enforceable checks.

The snapshot is a regular `.json` file of at most 8 MiB with these fields:

- `expected_sha` is the 40-character commit under evaluation.
- `required` lists the check names to account for.
- `checks` holds records with `name`, `sha`, `status`, and `conclusion`.
  Include timezone-aware ISO 8601 `started_at` and `completed_at` times
  when several attempts share a check name and commit.

Attempt start time determines order when available for every matching
attempt. When all attempts are complete and start times are missing, the
evaluator uses completion time. An incomplete attempt with no reliable
order yields `NOT_RUN`. Conflicting results at the same latest timestamp
yield `INFRASTRUCTURE_ERROR`.

An applicable success requires a completed result from the expected commit.
Skipped, pending, stale and deferred checks are `NOT_RUN`. An explicit
`not_applicable` declaration with a reason can account for an inapplicable
check. Use `blocked: true` and optionally `blocked_reason` to record an unmet
prerequisite. The aggregate uses the first present result in this order:
`INFRASTRUCTURE_ERROR`, `FAIL`, `BLOCKED`, `NOT_RUN`, `PASS`,
`NOT_APPLICABLE`. An all-inapplicable snapshot yields `NOT_APPLICABLE`.

The snapshot records caller-supplied evidence. The caller verifies the
producer, artifact provenance and runtime scope before interpreting the
output. A Draft build deferral supplies no Windows validation evidence.

```bash
python3 tools/quality-gate/evaluate_quality_gate.selftest.py
python3 tools/quality-gate/evaluate_quality_gate.py snapshot.json
```
