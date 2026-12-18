# Review guide

For Claude Code Review and `/code-review` on this repo. This is a public template for
running Prowler against AWS accounts from GitHub Actions through OIDC. People copy it
into their own organizations, so a weakness here ships to every copy.

## Important

Report as Important, with the file and line that shows it:

- **OIDC trust or role permissions wider than a read-only scan needs.** The runner
  role's trust (`terraform/scanner/`) must stay pinned to `main` of one repo by
  immutable ID (and to `scan_workflow_path` when set). `ProwlerScan`
  (`terraform/org-roles/templates/prowler-scan-role.yaml`) stays `SecurityAudit` plus
  the documented read grants. Any write action, `iam:PassRole`, a wildcard principal,
  `sts:AssumeRole` outside the organization, S3 writes outside `reports/`, or SES sends
  to anyone but the configured recipient is Important.
- **Partition breakage.** A hardcoded `arn:aws:` (outside test fixtures), a hardcoded
  commercial region or endpoint, or anything that breaks `AWS_PARTITION=aws-us-gov`.
  Setting `AWS_USE_FIPS_ENDPOINT` workflow-wide is Important too: Prowler's botocore
  builds `-fips` hosts that don't exist for some GovCloud services, so the scan steps
  must keep the standard endpoints.
- **Findings or account IDs leaking into new public output.** The scan workflow
  already puts account IDs and severity counts in its job names, summaries, logs and
  one-day artifacts; that is documented and accepted (copies should be private).
  Important is anything beyond that: finding details in summaries or logs, PR
  comments, README examples or test fixtures with real IDs, or the records sent to
  Jev and Claude without masking (resource names, ARNs, 12-digit account IDs).
- **Unpinned versions.** An action not pinned to a full commit SHA, Prowler or any
  Python package installed outside the hash-pinned `requirements/*.txt`
  (`--require-hashes`), or a lock regenerated without the overrides file.
- **Weakened workflow hardening.** Removing or loosening harden-runner (the scan jobs
  use `egress-policy: block` with an allow list), `persist-credentials: false`,
  top-level read-only `permissions`, `id-token: write` added to a job that doesn't
  assume a role, API keys or AWS credentials given to a job that didn't hold them, new
  `pull_request_target` or `workflow_run` triggers, or `${{ }}` expressions expanded
  inside `run:`. Don't change `prowler-scan.yml` triggers or permissions without saying why.
- **Changes to the checks themselves.** `scripts/check.sh`, `ci.yml`, the Terraform
  tests or the pytest suite changing so that a weaker setup passes: a removed assertion,
  a skipped test, a narrowed fmt/validate scope, an `if:` that can skip a required job.
- **Triage trust.** Finding text reaching Claude as instructions rather than data, a
  fix suggestion shown without the warning pattern check, or a baseline taken from a run
  not on the default branch.

## What broke before (from CHANGELOG)

- The `triage` baseline accepted any run labelled with the default branch's name,
  including a fork PR from a branch called `main`, which could hide new findings.
- A separate `job_workflow_ref` trust condition that IAM doesn't evaluate for GitHub
  tokens would have blocked the role; the pin moved into `sub`.
- The README claimed scan results never reach the repo; job summaries, logs and
  artifacts carry them. `docs/COST.md` once suggested making the repo public.
- The email's 30 MiB attachment cap could exceed SES's 40 MB message limit; one
  truncated OCSF file aborted the whole email or triage job.
- The Prowler lock was not recompiled after the overrides changed, leaving patched
  pymongo and h2 versions unapplied.

## Skip

- Lockfiles (`requirements/*.txt`, `.terraform.lock.hcl`) line by line: check only that
  a lock change matches its `.in` file and the compile command in its header.
- Generated output and the findings the tools report themselves (pytest,
  `terraform validate`/`test`, Checkov, Trivy, Gitleaks, zizmor, CodeQL). A passing
  tool never ends the review of what the code does.

## Nits

Report at most 5 nits per review. Without this cap one PR ran 50+ review/fix rounds
overnight.
