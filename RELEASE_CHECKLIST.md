# Release checklist: v1.3.0

Release branch: `release/v1.3-rc` (from `main` at `8f3a9e5`). Scope: `[1.3.0]` in
`CHANGELOG.md`, mainly the post-quantum readiness checks. Baseline: the README's
documented setup, workflows and security notes, commercial partition.
v1.2.0's checklist is in git at tag `v1.2.0`.

Status: PASS, OPEN (still to run), BLOCKED (needs the owner).

| # | Criterion | Status | Evidence / blocker |
|---|---|---|---|
| 1 | All three Terraform stacks pass `fmt -check` and `validate`; `terraform test` passes for the scanner | PASS | `bash scripts/check.sh`, 2026-12-30. 9 test runs, plan-only with dummy credentials: **mocked AWS** |
| 2 | pytest passes | PASS | 549 passed. Prowler, AWS, Jev, Claude and SES are stubbed: **mocked**. The post-quantum tests also pass against Prowler 5.45.0 |
| 3 | No open Dependabot, code-scanning or secret-scanning alerts | PASS | GitHub API 2026-12-30: 0 / 0 / 0 |
| 4 | Independent security review of `v1.2.0..main`: no unresolved high or critical | PASS | One Codex review: 3 findings, see [Review](#review) |
| 5 | VPN Diffie-Hellman grades match the advisory | PASS | Read against PP-26-4956 Table II (3072-bit MODP or more, P-384) and section 1 (P-521) |
| 6 | Live scan passes on the release candidate | PASS | 2026-12-30, private copy, manual run: 7/7 accounts, triage and email succeeded. See [docs/PROOF.md](docs/PROOF.md#v130-release-candidate-2026-12-30) |
| 7 | CI and Security Scan pass on the release PR head | PASS | 12/12 on PR #67 at `0605b1e` |
| 8 | Release cut: tag `v1.3.0`, GitHub release | PASS | Owner approved 2026-12-30. PR #67 squash-merged as `4bd85a6`; CI, Security Scan, CodeQL and Scorecard passed on it; tag and GitHub release published |
| 9 | GovCloud partition | OPEN (not a release commitment) | Documented as untested |

## Decisions

- **Release as 1.3.0** (minor): new checks, no breaking change and no new IAM permissions. The first scan after updating reports existing classical cryptography as new findings.
- **An account with no post-quantum findings gets a notice, not a failure.** Prowler writes no report when its checks match nothing, which is normal in small accounts. A crash or a non-zero exit still fails the job.

## Review

| Finding | Outcome |
|---|---|
| The merge was skipped without a word when the post-quantum report was missing | Fixed: the run shows a notice |
| The VPN check might miss later pages of results | Not a problem: `DescribeVpnConnections` has no pagination |
| API Gateway v2 custom domains might not be listed | Not confirmed either way. The check reads the domains that Prowler lists through API Gateway's `GetDomainNames` |

## Not covered live

The live run used the private copy, which showed the line in the first review row as a warning; the
template shows a notice. The Private CA, load balancer, API Gateway, Transfer Family and VPN checks had no
resources to grade.
