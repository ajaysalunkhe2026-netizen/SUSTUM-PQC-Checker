# SUSTUM branch integration plan

Audit date: 2026-12-02

## Verified pull-request topology

| PR | Head | Base | Current status |
|---|---|---|---|
| #3 | `fix/phase1-final` at `e3fcfc5a62659cc43b90e513d1c14136135345b5` | `feature/reliable-pqc-cbom` at `97460d1cd211b637fa1cf97539a705d47b6782ad` | Open, unmerged, GitHub reports non-mergeable |
| #5 | `stage2-4-browser-native-clean` at `2d4e664b54558823dc272f02597dc3c1bc30d680` | `fix/phase1-final` at `e1bc613864b0520ae1efb5cd99544e4c7eb79f66` | Open, unmerged, GitHub reports non-mergeable |
| #6 | `completion/sustum-product-research` at `00518529902fc55cc9395021d0698b937e52250e` | `stage2-4-browser-native-clean` at `2d4e664b54558823dc272f02597dc3c1bc30d680` | Open, unmerged, GitHub reports mergeable |

PR #6 is a direct descendant of the PR #5 head: comparing `stage2-4-browser-native-clean` to `completion/sustum-product-research` reports 37 commits ahead and 0 behind. This is the safe, currently tested browser remediation chain.

The PR #3 and PR #5 metadata report different SHAs for the shared branch name `fix/phase1-final` (PR #3 head `e3fcfc5...`, PR #5 base `e1bc613...`). That inconsistency must be reconciled against live refs before attempting to merge either PR.

## Divergence against other branches

The GitHub compare endpoint reported these relationships at audit time:

- `main...completion/sustum-product-research`: diverged; completion is 277 commits ahead and 5 behind.
- `fix/phase1-final...completion/sustum-product-research`: diverged; completion is 121 ahead and 2 behind.
- `feature/reliable-pqc-cbom...completion/sustum-product-research`: diverged; completion is 147 ahead and 1 behind.
- `stage2-4-browser-native-clean...completion/sustum-product-research`: ahead; completion is 37 ahead and 0 behind.

These counts are branch-history metadata, not a substitute for file-level semantic review.

## Recommended integration sequence

1. Keep PR #6 as the tested browser-remediation PR against `stage2-4-browser-native-clean`. Do not merge it until its review and the upstream branch sequence are agreed.
2. Refresh the live refs for `main`, `feature/reliable-pqc-cbom`, `fix/phase1-final`, and `stage2-4-browser-native-clean`; the existing PR metadata shows a shared-branch SHA discrepancy.
3. Produce a file-level conflict inventory for the Python engine, dependency inventory, Flask API, report/recommendation code, browser app, tests, workflows and docs.
4. Create a new integration branch from the intended release base only after the owner chooses that base. Bring in reviewed Python and browser changes as logical commits; resolve conflicts by behavior and tests, not by accepting one side wholesale.
5. Run Python tests/evaluators, browser tests/build, official CycloneDX schema validation and hostile ZIP tests on the integration branch's exact final SHA.
6. Open a new integration PR. Keep `main` unchanged until review, evidence and owner approval are complete.

## Guardrails

- Do not merge PR #3 or #5 solely because their individual code looks complete; both currently report non-mergeable.
- Do not force-push or rewrite shared branches to make the graph appear linear.
- Do not merge PR #6 into `main`; it is based on the browser development branch.
- Do not claim that passing CI on PR #6 validates the full Python+browser integration against `main`.
- No production deployment is authorized by this plan.
