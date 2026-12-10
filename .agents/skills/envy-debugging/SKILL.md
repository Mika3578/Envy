---
name: envy-debugging
description: Finds the root cause of an Envy failure before any fix, then proves the fix with evidence. Use when a test, build, CI check (MSVC build, EnvyTests, Format Check, CodeQL, Sonar, secret-scan) or runtime behaviour fails, when a fix did not work, or before claiming something is fixed or passing.
---

# Envy debugging and verification

No fix without a root cause; no claim without fresh evidence.

## 1. Investigate

- Read the whole error: failing check, step, file:line, message. For CI,
  read the log (`gh run view <run-id> --log-failed`, the Sonar issue, or the
  CodeQL alert), never just the status.
- Confirm the result belongs to the current head SHA; older results are
  obsolete.
- Reproduce locally when the platform allows it. MSVC builds and EnvyTests
  run only on Windows CI: reproduce what you can (self-tests, scripts, Remote
  tests, a minimal parser harness) and say what you could not.
- Check recent changes: `git log -p origin/develop..HEAD -- <path>`.
- Write the cause signature: check name + step, rule or test + file:line or
  message, ignoring SHAs and timestamps.

## 2. Compare

Find working code that does the same thing (another protocol handler, an
older commit, the reference client in
`docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`) and list every difference.

## 3. Hypothesize

State one hypothesis ("X fails because Y") and test it with the smallest
change or experiment. One variable at a time.

## 4. Fix

1. Write a test that fails for the reason found, where practical.
2. Make one fix at the root cause, not at the symptom.
3. Run the test and the related checks; read the output.
4. Close the loop: if the same class of failure can recur elsewhere, add the
   guard that catches it (a test, a check script with a self-test, a hook,
   a `DOC_RULES` entry) in the same PR, or open an issue naming it. Prefer a
   deterministic check to a new sentence in `AGENTS.md`.

If the same signature fails on two successive heads, or three fixes have
failed, stop: question the design and escalate with `needs-human` instead
of trying a fourth fix.

## Verify before claiming

| Claim | Evidence needed |
| --- | --- |
| Tests pass | the test command's output with zero failures, this run |
| Build passes | a Windows CI build run on the current head (not a Draft deferral) |
| Bug fixed | a regression test that fails without the fix and passes with it |
| CI green | check runs for the current head SHA, all required ones successful |
| Agent or bot work done | the diff and its checks, not the agent's own report |

Words like "should", "probably" or "seems to" mean the claim is not
verified yet: run the check or report it as untested.
