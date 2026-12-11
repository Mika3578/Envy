# Advisory merge train for develop

Status: proposed in #678
Last updated: 2026-12-11
Scope: readiness for a maintainer-managed sequence of manual squash merges

## Plan and handoff

Inspect PRs in dependency order from a clone with Git 2.40+, Bash, Python 3
and an authenticated GitHub CLI:

```bash
python3 .github/scripts/merge-train.py plan --order 645,679
```

| Result | Meaning |
| --- | --- |
| CANDIDATE | The technical checks inspected by the planner pass for the displayed HEAD and base. The maintainer verifies the final diff, policy review, dependencies, and GitHub's merge state before squashing. |
| UPDATE | The branch is behind the recorded base. Update it through the normal PR workflow and reassess the evidence. |
| WAIT | Required checks are missing or in progress. Watch the current PR head with GitHub CLI. |
| BLOCK | An applicable check, unresolved thread, evidence requirement, or PR state needs attention. |
| SKIP | The patch touches governance paths and goes through the maintainer's explicit governance review. |

The planner reads the live required contexts with their pinned GitHub Apps,
review threads, the curated squash summary, PR phase, and the runner labels
for the two Release builds. A Draft deferral supplies no Windows evidence.
The planner reports each PR independently. The maintainer works on the first
unblocked dependency and rechecks every subsequent PR against the new base.

Protect develop remains authoritative for code scanning, Code Quality, and
mergeability. Follow [PR workflow](pr-workflow.md) for independent review,
permission boundaries and manual squash finalization. GitHub's [native merge
queue](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue)
is unavailable for personal-account repositories.

After each squash, verify applicable push runs for that exact new
`develop` commit. Start with `gh run list --branch develop --event push
--commit SHA` and attach to each expected in-progress run using
`gh run watch RUN_ID --compact --exit-status --interval 3`. Expect Build
when its push path filter applies, along with Code Quality, CodeQL,
CodeQL C# and Security when their triggers apply. An applicable missing,
cancelled or failed run stops the sequence for diagnosis. A path filter
can make a workflow inapplicable. Re-run the plan on the new base after
integration checks pass.

## Runtime evidence

The advisory job examines runtime attestations for normal and high-risk
changes (tiers M and H). The maintainer verifies whether a current artifact
exercises the behavior. A build alone supplies compilation evidence.
Record `not-needed` with a technical explanation when targeted automated
tests cover the behavior. Use `failed` to revoke an earlier applicable
validation. Governance changes still require explicit maintainer review.

Take HEAD, base and built commit from the tested artifact manifest and generate
the comment:

```bash
python3 .github/scripts/merge-train.py attest --pr 645 --result validated \
  --head HEAD_SHA --base BASE_SHA --built BUILT_SHA --evidence-kind human \
  --provenance 'ARTIFACT_OR_JOB_URL' --evidence 'Observed behavior and outcome'
```

The maintainer checks the artifact digest, architecture, toolchain, test
results and isolation evidence, then posts the generated comment. Re-run
the advisory job for the current candidate if needed. The command formats
the declaration. The referenced artifact and results require separate
verification. Use a disposable hosted runner, Windows Sandbox or an
approved dedicated VM for runtime validation.

The comment binds the PR's diff fingerprint (`git patch-id --verbatim`) to
its exact HEAD and base. A changed HEAD or base requires a new assessment.
The last matching attestation from a trusted author applies. A validated
comment needs the built SHA and a provenance reference. The repository
owner is trusted by default. Local operators may extend that set with
`--trusted` or `MERGE_TRAIN_TRUSTED` when appropriate.

`Merge gate` is an advisory GitHub Actions job with a read-only token.
Its workflow definition is evaluated from the PR, so governance changes
still require the maintainer's review. Draft runs report `NOT_RUN` for
runtime evidence. The offline snapshot evaluator proposed in #672 is
experimental. It has no role in the planner or Protect develop.
