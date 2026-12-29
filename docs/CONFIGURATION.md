# Configuration

## Common changes

| Want | Change |
|---|---|
| More regions | `gh variable set SCAN_REGIONS --body "us-east-1 us-west-2"` (space-separated; default `us-east-1`) |
| Different schedule | `cron` in the workflow |
| GovCloud partition | Repository variables: `AWS_PARTITION=aws-us-gov`, `AWS_REGION=us-gov-west-1`, `SCAN_REGIONS="us-gov-west-1 us-gov-east-1"`. Terraform: add `region = "us-gov-west-1"` to each `backend.hcl`, pass `-var region=us-gov-west-1` to every stack, and set `AWS_USE_FIPS_ENDPOINT=true` in the shell that runs it. The workflow sets `AWS_USE_FIPS_ENDPOINT=true` itself when `AWS_PARTITION=aws-us-gov` on its own AWS calls (credentials, Organizations, the S3 upload and the SES email). The Prowler scan steps run without it, an accepted decision: Prowler's boto3 would build `-fips` hosts that don't exist for some GovCloud services and lose those checks, so Prowler uses the standard endpoints. Not yet tested live in GovCloud (see [docs/PROOF.md](PROOF.md)) |
| Upgrade Prowler | The version in `requirements/prowler.in`, then recompile `requirements/prowler.txt` (command in that file); review the [release notes](https://github.com/prowler-cloud/prowler/releases). Also re-sync `terraform/org-roles/templates/prowler-scan-role.yaml` with upstream `permissions/prowler-additions-policy.json` |
| Keep reports longer or shorter | `report_retention_days` in `scanner` |
| Scan only some accounts | Run the workflow by hand with the `accounts` input: `gh workflow run prowler-scan.yml -f accounts=123456789012,210987654321`. `target_ou_ids` in `org-roles` only limits which OUs' member accounts get the `ProwlerScan` role (the management account always gets it). It does not filter the scan list: scheduled runs still try every active account, and the scan job fails for any account without the role |
| Mute an accepted finding | Copy `config/mutelist.example.yaml` to `config/mutelist.yaml` and edit it. The scan passes it as `--mutelist-file` automatically |
| Change Prowler's check settings | Add `config/prowler-config.yaml` (Prowler's configuration file). The scan passes it as `--config-file` automatically. Optional; without it Prowler uses its defaults |

## Production hardening

The defaults are built for the lowest cost. For production, set these in
`terraform/scanner/terraform.tfvars` and apply:

```hcl
create_kms_key        = true # customer-managed KMS key for the reports bucket, rotated yearly
enable_access_logging = true # S3 server access logs in prowler-reports-logs-<account>
scan_workflow_path    = ".github/workflows/prowler-scan.yml" # after step 3's subject template change
```

- **Workflow pin:** `scan_workflow_path` needs the subject template change in
  [step 3 of the setup guide](SETUP.md#3-scanner-stack-security-account) first, or the scan fails.
- **KMS key:** about $1/month. The bucket uses an S3 bucket key, so KMS request
  charges stay small. The runner role can use it only through S3 uploads
  (`kms:GenerateDataKey`, plus `kms:Decrypt` for multipart uploads) and still has no
  `s3:GetObject`, so it cannot read reports back. To read
  reports, a principal needs `kms:Decrypt` on the key (`kms_key_arn` output) through
  IAM; the key policy delegates to IAM in the security account. Reports written before
  the switch stay SSE-S3 until they expire.
- **Access logging:** a few cents a month. The log bucket uses SSE-S3, because S3 access
  log delivery does not support SSE-KMS default encryption. Logs expire after
  `report_retention_days`.
- Also protect `main` (required reviews, no force pushes), keep the repo private, and
  limit who can edit repository variables.

## Limits

- GitHub allows at most 256 jobs per matrix, so one run scans at most 256 accounts. Larger
  organizations can run the workflow several times with the `accounts` input.
- At most 5 accounts scan at once (`max-parallel`). The rest queue.

## Service control policies

Prowler needs to reach every region you scan, and the StackSet needs to
update `ProwlerScan` in every account. If your organization uses SCPs that
restrict regions or protect IAM roles (for example
[aws-org-guardrails](https://github.com/DustyStudy/aws-org-guardrails)):

- Exempt `arn:aws:iam::*:role/ProwlerScan` and
  `arn:aws:iam::*:role/stacksets-exec-*`, the role service-managed StackSets
  use in member accounts. `ProwlerScan` is read-only, so the exemption only
  lets it read.
- Protect the same role names, so nobody in a member account can create or
  change a role with those names and inherit the exemption.
- Otherwise a region deny shows up as access-denied errors for every region
  in `SCAN_REGIONS` outside the allowed list, and StackSet updates fail.
