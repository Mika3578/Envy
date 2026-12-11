# Advisory SHA-exact quality gate

This directory holds an advisory prototype. It is not wired into a workflow,
not a required Protect develop context, and not a merge decision.

`evaluate_quality_gate.py` reads one regular `.json` snapshot named on the command line. The path is resolved first; symlinks, non-files, and files larger than 8 MiB are rejected. The snapshot contains:

- `expected_sha`: the commit under evaluation
- `required`: check names that must be accounted for
- `checks`: recorded results with `name`, `sha`, `status`, and `conclusion`

Statuses are `PASS`, `FAIL`, `NOT_RUN`, `NOT_APPLICABLE`, and
`INFRASTRUCTURE_ERROR`. A skipped check is `NOT_RUN` unless the snapshot
declares `not_applicable` with a reason. A success recorded for another
commit does not satisfy the expected commit. Deferred Draft builds stay
`NOT_RUN` even when the job conclusion is success.

The aggregate is `PASS` only when every required check is `PASS` or an
explicit `NOT_APPLICABLE`. Otherwise the aggregate is the strongest
non-pass status: `INFRASTRUCTURE_ERROR`, then `FAIL`, then `NOT_RUN`.

```bash
python3 tools/quality-gate/evaluate_quality_gate.selftest.py
python3 tools/quality-gate/evaluate_quality_gate.py snapshot.json
```
