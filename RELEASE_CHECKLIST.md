# Release checklist: v1.2.0

Release branch: `release/v1.2-rc` (from `main` at `2c816c3`). Scope: the
`[Unreleased]` section of `CHANGELOG.md` (findings triage, #37 to #47, plus
Dependabot bumps) and changes from the release review. Baseline: the README's
documented setup, workflows and security notes, commercial partition.
v1.1.0's checklist is in git at tag `v1.1.0`.

Status: PASS, FAIL, OPEN (needs a run that can't happen locally), BLOCKED (needs the owner).

## Criteria

| # | Criterion | Status | Evidence / blocker |
|---|---|---|---|
| 1 | All three Terraform stacks pass `fmt -check` and `validate` | PASS (baseline) | Local Terraform 1.16.6, 2026-12-01, on `2c816c3` (AWS provider 6.74.0) |
| 2 | `terraform test` passes for the scanner stack | PASS (baseline) | 9 passed, 0 failed. Plan-only, dummy credentials: **mocked AWS** |
| 3 | pytest passes in a fresh venv from the hash-pinned lock | PASS | 509 passed on `2372d69` (baseline 488 on `2c816c3`), fresh venv, `pip install --require-hashes -r requirements/dev.txt`. Jev, Claude and SES are stubbed: **mocked** |
| 4 | No hardcoded `arn:aws:` in Terraform or workflows | PASS (baseline) | grep over `terraform/` and `.github/`: none outside tests |
| 5 | No open Dependabot, code-scanning or secret-scanning alerts | PASS | GitHub API 2026-12-02, after final CI: 0 / 0 / 0 |
| 6 | Independent security review of `v1.1.0..HEAD`: no unresolved high/critical | PASS | 0 critical/high. Opus reviewer (security) and Sonnet reviewer (correctness), then a separate Opus review of `fd2b0c6`. Behavior and accepted items are under [Reviewed behavior](#reviewed-behavior) |
| 7 | CI and Security Scan pass on the release PR head | PASS | 12/12 on PR #48 at `5af0cda` (Terraform x3, pytest, CodeQL x3, Checkov, Trivy x2, Gitleaks, zizmor). Fresh clone + hash-pinned install at `5af0cda`: pytest 509 passed, fmt/validate x3, `terraform test` 9/9, actionlint and zizmor clean. Later commits on the branch change this file only |
| 8 | Live scan with triage passes on the release candidate | PASS | 2026-12-02, private copy `main` at `eea1dd9` (prowler-aws #50: the same triage code and tests as this branch at `2372d69`, plus harden-runner v2.23.0), manual run 46806198721: discover, 4/4 scans, triage and email succeeded in 6 min 42 s with egress blocked in every job. The baseline lookup picked run 46338272321 (manual, 2026-11-30, on `main`). Triage: 7 new findings in 7 checks, ranked by Jev and advised by Claude, no skip or timeout warnings. SES returned a MessageId. Not covered live: the AWS provider 6.74.0 bump (no apply was needed; covered by `terraform validate`/`test`) and the malformed-input paths (unit tests only) |
| 9 | README and CHANGELOG match the code | PASS | README security notes, test results and CHANGELOG `[Unreleased]` cover the reviewed behavior below |
| 10 | Release cut: CHANGELOG `[1.2.0]` dated, tag, GitHub release | PASS | Owner approved 2026-12-02. PR #48 squash-merged as `9e2a002` after 12/12 checks on `884163a`; tag `v1.2.0` on `9e2a002`, GitHub release published as Latest 2026-12-02 with the CHANGELOG section as notes. CI on `main` passed |
| 11 | GovCloud partition | OPEN (not a release commitment) | Documented as untested |

## Decisions

- **Release as 1.2.0** (minor): the triage job, new optional secrets and config, no breaking changes; users without `REPORT_EMAIL` see no change.
- **Baseline trust by ancestry, not by storage move.** The stronger option (keep the baseline in the reports bucket, written under the `main`-pinned OIDC role) would give the triage job, or the email job, a new S3 read/write path and change IAM. The compare-API check closes the reachable paths (fork PRs, tag named `main`) with no new permissions. Residual: anyone who can merge to `main` can change the baseline, which they could already do by changing the workflow.
- **Bad inputs degrade, never stop the report.** Truncated reports, malformed baselines and off-scale Jev scores each fall back the way a missing input does.

## Reviewed behavior

| ID | Behavior | Evidence |
|---|---|---|
| B1 | The triage baseline comes only from `schedule` or `workflow_dispatch` runs whose `headSha` the compare API reports as on the default branch, so a fork pull request or a tag named `main` cannot supply it | `prowler-scan.yml`. Dry run against the private copy's 10 latest runs: all accepted (`ahead`); a non-ancestor commit returns `behind` and is skipped. No unit test (shell step); checked by the dry run and actionlint/zizmor |
| B2 | A truncated or malformed report is skipped with a warning; its accounts keep their earlier list | `test_a_bad_report_file_*`, `test_a_report_of_the_wrong_shape_*` (4 cases) |
| B3, B4 | A malformed or empty previous `seen-findings.json` counts as no baseline | `test_a_bad_or_empty_previous_list_*` (6 cases) |
| B5 | A Jev score outside 0-2 / 0-1, `NaN` or `Infinity` counts as a failed call | `test_jev_scores_outside_the_scale_are_rejected` (4 cases) |
| B10 | A malformed finding is skipped on its own. `triage.json` carries `skipped`, and the email says how many were left out | 7 test cases (odd-finding shapes, skipped count, email notice) |

Masking covers 12-digit IDs and the finding's own resource only (B6). B7 was a wording item.

Accepted, low severity:

| ID | Limitation | Reason |
|---|---|---|
| B8 | `_masked` also masks a short resource name where it appears inside other words (e.g. a bucket named `logs`) | Over-masking is the safe failure for a privacy control; it can only degrade ranking/advice text |
| B9 | Email rounds exposure half-to-even (`0.5` → Hygiene, `1.5` → Direct) | Jev scores are continuous; exact .5 is a tie either way |

## Follow-ups

Released 2026-12-02 as v1.2.0. The private copy is still on AWS provider 6.70.0 (template 6.74.0; matters only
at its next apply); GovCloud remains untested.
