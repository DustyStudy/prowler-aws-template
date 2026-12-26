# Security model

What the scanner's roles and jobs can reach, and the risk you accept by
running it. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

- Only workflows on `main` can assume the runner role (OIDC `sub` condition). PR branches cannot.
  With `scan_workflow_path` set and the subject template customized, only that workflow file
  can (`job_workflow_ref` inside `sub`).
- The runner can only assume roles named `ProwlerScan` in accounts of *your* organization
  (`aws:ResourceOrgID`), and can only `PutObject` under `reports/`.
- `ProwlerScan` is read-only (`SecurityAudit` + `ViewOnlyAccess` + Prowler's read-only additions)
  and trusts only the runner role. Read-only still covers sensitive data: Prowler's additions
  can fetch Lambda code and environment variables, ECR image layers and CloudWatch Logs
  events, so treat the runner role as able to read those in every account.
- The workflow's jobs run with `harden-runner` in block mode. For the jobs that hold AWS
  credentials (discover, scan, email) the allowlist names GitHub, Azure artifact storage
  (scan and email jobs), PyPI (scan job) and `*.amazonaws.com`. These are
  multi-tenant domains, so it narrows exfiltration of the job's credentials but cannot rule it out.
- The `triage` job holds the two optional API keys (`TYPESAFE_API_KEY`, `ANTHROPIC_API_KEY`)
  but no AWS credentials. Its allowlist is different: GitHub, Azure artifact storage, PyPI,
  `api.typesafe.ai` and `api.anthropic.com`, and no `*.amazonaws.com`. It reads the scan's
  findings, so with a secret set, masked finding text leaves your AWS boundary
  (see [Email reports](EMAIL_AND_TRIAGE.md)). GitHub and Azure artifact storage are
  multi-tenant here too, so a compromised package could still send the keys out that way;
  every package the job installs is hash-pinned.
- The `triage` job takes its baseline (the previous `seen-findings` list) only from a
  scheduled or manual run whose commit is on the default branch, so a fork pull request or
  a tag named like the branch cannot supply it. A malformed list, a truncated report from
  a failed scan, or a finding of an unknown shape is skipped with a warning instead of
  failing the job, and the email says how many reports or findings were left out.
- The reports bucket is versioned, so a report overwritten by a workflow on `main` stays
  recoverable (`aws s3api list-object-versions`) until its old version expires. Nothing
  alerts on an overwrite, and a plain download returns the newest version.
- By default the reports bucket uses SSE-S3 and has no access logging, to keep cost near
  zero. **For production, or a NIST SP 800-53 Moderate/High baseline, turn both on** (see
  [Production hardening](CONFIGURATION.md#production-hardening)).
- Protect `main` with branch protection. Anyone who can push to it can change the workflow.
- Third-party actions are pinned to commit SHAs. Dependabot opens PRs to update them.

## Accepted risk: ProwlerScan can read some data

`terraform/org-roles/templates/prowler-scan-role.yaml` copies upstream Prowler's
`permissions/prowler-additions-policy.json`, which includes grants that read data, not
only configuration:

- `lambda:GetFunction*`: function code and environment variables
- `logs:FilterLogEvents`: CloudWatch Logs events
- `ecr:BatchGetImage` and `ecr:GetDownloadUrlForLayer`: container image layers

These are kept on purpose because Prowler's checks call them, for example
`awslambda_function_no_secrets_in_code`, `awslambda_function_no_secrets_in_variables` and
`cloudwatch_log_group_no_secrets_in_logs`, plus its ECR image inspection; without them
those checks fail or report errors. The cost is that the runner role, through `ProwlerScan`, can read that data in
every scanned account, so protect `main` and the runner role's trust policy accordingly.
