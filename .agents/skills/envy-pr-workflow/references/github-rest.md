# GitHub REST routes for Envy PR work

Cloud sessions often block GraphQL, so `gh pr view`, `gh pr checks` and
`review-digest.py --print` can fail there. These REST routes work with
`gh api`, every route under `repos/Mika3578/Envy`:

| Need | Route |
| --- | --- |
| PR state, head SHA, `mergeable_state` | `pulls/<N>` |
| Changed files | `pulls/<N>/files?per_page=100` |
| Check runs on a SHA | `commits/<sha>/check-runs?per_page=100` |
| Commit statuses (Sonar) | `commits/<sha>/status` |
| Review threads | `pulls/<N>/ccr/review_threads` (page with `per_page=100&page=N`, keep `resolved==false`) |
| One review comment | `pulls/comments/<id>` |
| Reply in a thread | `POST pulls/<N>/comments/<id>/replies -f body=...` |
| Resolve a thread | `POST pulls/<N>/ccr/comments/<id>/resolve` |
| Mark Ready / back to Draft | `POST pulls/<N>/ccr/ready_for_review`, `POST pulls/<N>/ccr/convert_to_draft` |
| Add a label | `POST issues/<N>/labels -f "labels[]=stage:live-test"` |
| PR conversation (Review digest comment) | `issues/<N>/comments` |
| Live merge rules for develop | `rules/branches/develop` |

Failed job logs: `gh run view <run-id> --log-failed`. Sonar issues:
`https://sonarcloud.io/api/issues/search?componentKeys=Mika3578_Envy&pullRequest=<N>&statuses=OPEN,CONFIRMED`.

`--paginate` can stop after the first page; page explicitly with
`per_page=100&page=N`.
