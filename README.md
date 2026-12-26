# AWS Organization Prowler Scan Template

[![CI](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/prowler-aws-template/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/prowler-aws-template)

Low-cost, org-wide [Prowler](https://github.com/prowler-cloud/prowler) scanning for AWS.
Prowler runs **weekly in GitHub Actions** (no always-on AWS compute), assumes a read-only
role in every account of the AWS Organization, and writes HTML/CSV/OCSF reports to S3.

When email is enabled, optional triage lists the newly failed findings by check. With a TypeSafe API key, [Jev ranks the checks](#new-findings-ranked-by-jev-optional) by exposure, and with an Anthropic API key, [Claude gives the top 10 new checks](#verdicts-and-fixes-from-claude-optional) a verdict, a reason and a fix. In an [evaluation on 56 synthetic findings](docs/TRIAGE_EVAL.md), including prompt injections planted in finding text, Claude made no dangerous dismissals and obeyed no injections. Its suggested fixes still need review, and its verdicts on real findings have not been scored yet.

Expected AWS cost is **well under $1/month** under the [documented cost assumptions](docs/COST.md). The [reference deployment](docs/PROOF.md) scanned a four-account organization.

The template uses your AWS account IDs, report bucket, and GitHub deployment configuration.
You supply those at setup time, and they stay in gitignored files (`terraform.tfvars`,
`backend.hcl`) and in GitHub repository variables.

## How it works

A 106-second film (narrated):

https://github.com/user-attachments/assets/23fdb459-8bd6-427a-8097-52dab04e3f95

<details>
<summary>Transcript</summary>

Somewhere in your AWS accounts, one setting just changed. A storage bucket is open to the internet. Who would notice?
And a scanner that never stops is a bill that never stops.

This is a template that scans your whole AWS organization, using Prowler, the open-source scanner. Once a week, it wakes
up in GitHub Actions, checks every account, and goes away. No scanning servers left running.

It stores no AWS keys. Each run gets short-lived access, then uses a read-only role in each account. Add a new account,
and the role is put there automatically.

The reports land in your own S3 bucket. Turn on email, and you get a summary too.

But a scan can find hundreds of problems. And most of them, you've seen before. With email on, each scan is compared
with the last one. And what's new is listed on its own.

Add a key for Jev, and the new checks are ranked by how directly an attacker could use them. Add a key for Claude, and
up to ten of them get a verdict, a reason, and a suggested fix.

It has scanned a real organization. Four accounts, in about six minutes. And the expected AWS cost? Well under one
dollar a month.

It finds problems, and explains them. It doesn't fix anything. And the AI's suggestions still need a person's review.

Free, and open source. Use this template. And see what's new.

The film shows release v1.2.0. The findings, counts and email are synthetic data run through the template's own scripts,
and the Jev scores and the Claude reply are simulated. Both services are optional; with a key set, they get partly
masked finding text. The 6 min 9 s run covered [four accounts](docs/PROOF.md). The cost is an estimate for 10 accounts,
one region and weekly scans, and leaves out GitHub Actions minutes and AI services ([assumptions](docs/COST.md)).

</details>

```
GitHub Actions (weekly cron / manual)
   │  OIDC (no stored AWS keys)
   ▼
Security account ── prowler-gha-runner role ── S3: prowler-reports-<acct>/reports/<date>/<account>/
   │  sts:AssumeRole
   ▼
Every org account ── ProwlerScan role (read-only; StackSet, auto-deploys to new accounts)
```

## Layout

| Path | Applied with | Purpose |
|---|---|---|
| `terraform/bootstrap/` | security account | S3 bucket for Terraform state (one-time, local state) |
| `terraform/scanner/` | security account | GitHub OIDC provider, runner role, reports bucket, optional budget |
| `terraform/org-roles/` | **management** account | StackSet → `ProwlerScan` in every member account, plus the management account itself |
| `.github/workflows/prowler-scan.yml` | – | Discovers accounts, scans each in parallel (max 5), uploads reports |
| `checks/` | – | Custom post-quantum readiness checks, run as a second Prowler pass per account (see [below](#post-quantum-readiness-checks)) |
| `config/mutelist.example.yaml` | – | Copy to `config/mutelist.yaml` to mute accepted findings |
| `config/triage-context.example.json` | – | Copy to `config/triage-context.json` to tell the optional Claude triage about planned changes |

## Get your own copy

Click **Use this template** on GitHub, or:

```sh
gh repo create <your-org>/prowler-aws --private --template DustyStudy/prowler-aws-template --clone
```

Keep your copy **private**. Scan results are never committed, but anyone who can read the
repo's Actions runs sees each account's severity counts (job summary), Prowler's run log
and, with email enabled, the full reports and the triage result (new checks, the accounts
they failed in, any advice) as one-day artifacts, plus the 30-day seen-findings list
(hashed finding IDs, listed per account ID). The repo variables also reveal your account IDs.

## Prerequisites

- Terraform >= 1.10, AWS CLI v2, `gh`
- Two AWS CLI profiles (IAM Identity Center/SSO is fine):
  - `security`: admin in the dedicated security/audit account
  - `management`: admin in the Organization management account

## Setup

### 1. Enable StackSets trusted access (once, management account)

```sh
aws cloudformation activate-organizations-access --profile management
```

### 2. Bootstrap the state bucket (security account)

```sh
cd terraform/bootstrap
AWS_PROFILE=security terraform init
AWS_PROFILE=security terraform apply
```

This stack's state is local. It only owns the state bucket, which has `prevent_destroy` set.

### 3. Scanner stack (security account)

```sh
cd ../scanner
cp backend.hcl.example backend.hcl                 # set bucket = <state_bucket output>
cp terraform.tfvars.example terraform.tfvars      # set github_owner, github_repo
AWS_PROFILE=security terraform init -backend-config=backend.hcl
AWS_PROFILE=security terraform apply
```

`github_owner` and `github_repo` must match **your** copy of this repo. The runner role
trusts only workflows on that repo's `main` branch. GitHub's OIDC subject for new repos
includes numeric IDs, so also set `github_owner_id` and `github_repo_id`:

```sh
gh api repos/<owner>/<repo> --jq '.owner.id, .id'
```

To confirm the format, run `gh api repos/<owner>/<repo>/actions/oidc/customization/sub`.
`use_immutable_subject` should be `true`. If it is `false`, change the `sub` condition in
`scanner/main.tf` to `repo:<owner>/<repo>:ref:refs/heads/main`.

The `sub` condition matches every workflow file on `main`. To limit the role to the scan
workflow, pin the file inside `sub`. IAM evaluates only the `amr`, `aud`, `email`, `oaud`
and `sub` claims of a GitHub token as condition keys, so a separate `job_workflow_ref`
condition would never match. After your first successful scan:

1. Add `job_workflow_ref` to the repo's OIDC subject template:

   ```sh
   gh api -X PUT repos/<owner>/<repo>/actions/oidc/customization/sub \
     -F use_default=false -f 'include_claim_keys[]=repo' \
     -f 'include_claim_keys[]=context' -f 'include_claim_keys[]=job_workflow_ref'
   ```

2. Set `scan_workflow_path = ".github/workflows/prowler-scan.yml"` and apply. The `sub`
   condition becomes
   `repo:<owner>@<owner-id>/<repo>@<repo-id>:ref:refs/heads/main:job_workflow_ref:<owner>/<repo>/.github/workflows/prowler-scan.yml@refs/heads/main`.

Do both, or neither: the template changes the subject of every token the repo issues.
Names are case-sensitive, and a mismatch fails the scan with
`Not authorized to perform sts:AssumeRoleWithWebIdentity`. To go back, unset the variable,
apply, and reset the template with `-F use_default=true`.

If the account already has the GitHub OIDC provider, set `create_github_oidc_provider = false`.

### 4. Org roles (management account)

```sh
cd ../org-roles
cp backend.hcl.example backend.hcl                 # same bucket, profile = "security"
AWS_PROFILE=management terraform init -backend-config=backend.hcl
AWS_PROFILE=management terraform apply -var scanner_account_id=<SECURITY_ACCOUNT_ID>
```

State stays in the security account; resources are created with management credentials.

> **Delegated admin?** Not needed. This stack always runs from the management account,
> which works whether or not the security account is a StackSets delegated administrator.

### 5. GitHub repository variables

```sh
gh variable set SCANNER_ACCOUNT_ID    --body "<security account id>"
gh variable set MANAGEMENT_ACCOUNT_ID --body "<management account id>"
gh variable set REPORTS_BUCKET        --body "prowler-reports-<security account id>"
```

(The values come from the `scanner` and `org-roles` outputs.) Until `SCANNER_ACCOUNT_ID`
is set, the scan workflow skips instead of failing.

### 6. First scan

```sh
gh workflow run prowler-scan.yml                          # all accounts
gh workflow run prowler-scan.yml -f accounts=123456789012 # one account
gh run watch
```

Each account's job summary shows failed findings by severity.

## Email reports (optional)

After each run, the `email` job sends one message with:
- A table of failed findings per account, not counting muted ones.
- The findings that are new since the last scan, grouped by check (see [below](#new-findings-ranked-by-jev-optional)).
- The critical and high checks.
- Each account's HTML report attached.

It uses Amazon SES in the security account (about $0.0001 per email).

To enable it:
1. Set `report_email` in `terraform/scanner/terraform.tfvars` and apply. AWS emails that address a verification link; click it.
2. `gh variable set REPORT_EMAIL --body "<same address>"`

The SES account stays in sandbox mode, which can send only to verified addresses. By default the sender and recipient are the same verified address. Use a team list address so everyone gets the report. If the first email lands in spam, mark it "Not spam". Unset the `REPORT_EMAIL` variable to turn emails off.

**Separate sender (optional).** Some mail providers, Gmail included, file mail "from" your own address as sent mail rather than showing it in the inbox. To avoid that, send from a second address, such as a `+prowler` alias:

1. Also set `report_from_email` in `terraform.tfvars` and apply. Click the verification link sent to that address too.
2. `gh variable set REPORT_FROM_EMAIL --body "$(terraform -chdir=terraform/scanner output -raw report_from_email)"`

### New findings, ranked by Jev (optional)

Whenever `REPORT_EMAIL` is set, the `triage` job compares each scan with the last one and lists the failed findings that were not there before, grouped by check. It needs no API key: without one, the new findings are listed by Prowler severity. The email shows the first 10 checks and counts the rest.

Each run keeps a `seen-findings` list as a 30-day artifact, and the next run reads it. The list holds hashed finding IDs, listed per account ID, so it shows your account IDs to anyone who can read the repo's Actions runs. With no earlier list, every finding counts as new.

> **Warning:** Jev (`api.typesafe.ai`) and Claude (`api.anthropic.com`) are commercial services outside your AWS boundary. Do not set either secret for GovCloud, CUI, or any scan data you are not allowed to send to them. The masking described below is partial.

To rank the new findings by how directly an attacker could use them, add a [TypeSafe](https://docs.typesafe.ai) API key:

```sh
gh secret set TYPESAFE_API_KEY
```

- The job sends [Jev](https://docs.typesafe.ai/api) one record per new check, taken from one of its new findings: check name, title, severity, resource type, status text and risk text.
- Before sending, the finding's resource names and ARNs are replaced with `<resource>` and every 12-digit number with `<account>`. Other identifiers inside the status text, such as a KMS key ID or a tag, are sent as they are.
- The job holds no AWS credentials, and it is the only job allowed to reach `api.typesafe.ai`.
- The ranking is a hint from an automated classifier, not a severity. Without the secret, or if Jev cannot be reached, the new findings are listed by Prowler severity. If Jev hangs, the job stops waiting for it after 2 minutes: the checks it did not rank are listed last, by severity, and the email says how many. If the `triage` job fails or is stopped anyway, the email says that this section is missing, its subject ends with `(triage missing)`, and the seen-findings list is not updated.

### Verdicts and fixes from Claude (optional)

To have Claude give the top 10 new checks a verdict (fix now, schedule, accept risk, likely false positive), a short reason and a CLI or Terraform fix in the email, add an [Anthropic API](https://platform.claude.com) key:

```sh
gh secret set ANTHROPIC_API_KEY
```

- One request per run to Claude Sonnet 5.5 (`claude-sonnet-5-5`), with the same masked records Jev gets plus each check's count and Jev exposure score. The list of accounts a check failed in is not sent. The request allows the API's server-side fallback, so a request Claude declines may be answered by another Claude model.
- If Claude refuses that request, each check is asked again on its own, so text in one finding cannot remove the advice for the others: up to 11 requests in that run, and at most 75 seconds more (cost in [docs/COST.md](docs/COST.md)). A finding Claude also refuses on its own is marked in the email: its text may contain instructions, so read it in the report.
- If Claude's reply leaves checks out, those checks are asked again on their own in the same way and within the same limits (one such round per run, so still at most 11 requests). A check that still has no advice is marked in the email.
- **Planned changes.** Copy `config/triage-context.example.json` to `config/triage-context.json` and list the changes you planned: an exact IAM role name or an exact tag key and value, each for named checks only, with a note you write. When new findings of such a check match, Claude also gets the note and how many matched, so a planned teardown or emergency-access role is not reported as an accident. This feature sends only the note and the counts; the masked record may still contain tag text that Prowler put in the status. Anyone who can set a tag or create a role in an account can make a finding match, so Claude is told to treat it as evidence, not proof: it should schedule a confirmation with you, not dismiss the finding and not revert the change. Remove a rule when its change is done. A missing or invalid file means no context.
- The SDK is installed from the hash-pinned `requirements/triage.txt`; the job may also reach `api.anthropic.com` and PyPI.
- **The fixes are unreviewed text from a model.** They use placeholders such as `<resource>`; check a fix before running it. A fix that matches a text pattern for deleting or detaching, opening access, restoring a key or secret, replacing a whole policy, or stopping logging gets a warning above it. A fix without a warning has not been reviewed either.
- Without the secret, or if the call fails any other way, the email has no advice.

How often those verdicts dismiss a finding that matters can be measured with `scripts/eval_triage.py`, on synthetic findings. It is run by hand and needs your own API key; see [docs/TRIAGE_EVAL.md](docs/TRIAGE_EVAL.md) for the results so far and their limits. [docs/TRIAGE_SHADOW_EVAL.md](docs/TRIAGE_SHADOW_EVAL.md) describes a shadow-mode comparison of severity-only sorting, Jev alone and Jev with Claude on real, redacted findings labelled by a second person; its labels are pending.

## Post-quantum readiness checks

`checks/` holds seven custom Prowler checks that grade cryptography against NSA
Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum*
(2026-12-01). Each check's metadata cites the advisory sections it applies.

| Grade | Prowler result | Examples |
|---|---|---|
| Post-quantum, CNSA 2.0 | PASS | KMS `ML_DSA_87`/`ML_KEM_1024`/AES-256, Private CA `ML_DSA_87`, ALB `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` (ML-KEM-1024, TLS 1.3 only) |
| Post-quantum, not CNSA 2.0 | PASS, text says "not CNSA 2.0" | KMS `ML_DSA_44/65`, ELB and API Gateway `*-PQ-2025-09` and Transfer Family `*-2025-03` on SFTP-only servers (hybrid ML-KEM-768), CloudFront `TLSv1.2_2018` or later |
| CNSA 1.0 classical, interim only [§2, Appendix Table II] | FAIL, medium | RSA 3072/4096, P-384/P-521, TLS 1.3-only classical policies, ELB `ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07` (TLS 1.2 with CNSA 1.0 suites only) |
| Below CNSA 1.0 [§1, §2] | FAIL, high | RSA 2048, P-256, secp256k1, SM2, Ed25519, TLS 1.0/1.1, TLS 1.2 policies without ML-KEM, PQ policies that still allow TLS 1.0, CloudFront's default certificate |
| Unknown, or unreadable | MANUAL | A KMS key spec, certificate algorithm or CloudFront policy AWS added later, or load balancer listeners Prowler could not read. An unknown ELB, API Gateway or Transfer policy fails at high instead |

| Check | Resource |
|---|---|
| `kms_key_pqc_readiness` | KMS customer managed keys (not pending deletion) |
| `acm_certificate_pqc_readiness` | ACM certificates in use (all of them with Prowler's `--scan-unused-services`) |
| `acmpca_certificate_authority_pqc_readiness` | Private CA root and subordinate CAs |
| `elbv2_listener_pqc_readiness` | ALB HTTPS and NLB TLS listeners, one finding per load balancer for its weakest policy |
| `cloudfront_distribution_pqc_readiness` | CloudFront viewer security policy |
| `apigateway_domain_name_pqc_readiness` | API Gateway custom domain names |
| `transfer_server_pqc_readiness` | Transfer Family servers. The ML-KEM is SSH key exchange only, so servers with FTPS, AS2 or FTP fail |

How the grading reads AWS's documentation:

- A TLS policy that offers hybrid ML-KEM passes even though it still offers classical
  groups (P-256, X25519) to clients without PQ support; otherwise nothing could pass.
  CloudFront offers `X25519MLKEM768` on every TLS 1.3 connection and every policy
  enables TLS 1.3, so its minimum version decides. Prowler's own
  `cloudfront_distributions_pqc_tls_enabled` is stricter: it passes only `TLSv1.3_2025`.
- AWS's PQ TLS policies use ML-KEM-768, not CNSA 2.0's ML-KEM-1024. Only the ALB
  `CNSA2` policies use ML-KEM-1024, and the `INTEROP2` one also allows TLS 1.2, so only
  `INTEROP1` grades CNSA 2.0.
- ACM offers no post-quantum certificate key yet, so every ACM certificate grades
  interim at best.
- Not checked: IAM server certificates (the API does not return the key algorithm).
  No GovCloud documentation confirms that the PQ policies or ML-DSA keys are
  available there. The checks grade by name, so they work in either partition.

Prowler 5.45.0 also ships its own pass/fail PQC checks for ELB, CloudFront, API
Gateway, Transfer Family, Private CA and IAM Roles Anywhere trust anchors, which run in the main pass. The custom checks add
the advisory's interim tier and cover KMS and ACM.

**How they run.** The scan job runs a second Prowler pass with `--checks-folder checks`
and `-c <the folder names>`, because `--checks-folder` on the main pass would turn off
Prowler's default run and with it the `compliance/` CSVs. The second pass writes
`prowler-pqc-<account>.{csv,html}` next to the main report in S3, and its OCSF
findings are appended to `prowler-<account>.ocsf.json` (not kept separately, so nothing counts them twice), so the job summary, triage and
email count them. The emailed HTML report is the main pass only. The extra pass needs
no new permissions (`SecurityAudit` covers the reads) and takes a few minutes per account.
`checks/pqc_grading.py` is not a check: the workflow puts `checks/` on `PYTHONPATH`
so the checks can import it. When AWS adds a policy or key spec, add it there.

## Viewing reports

```sh
aws s3 ls s3://prowler-reports-<id>/reports/ --profile security
aws s3 cp s3://prowler-reports-<id>/reports/<date>/<account>/prowler-<account>.html . --profile security
```

`compliance/` holds per-framework CSVs (CIS, NIST, SOC 2, and others).

## Common changes

| Want | Change |
|---|---|
| More regions | `gh variable set SCAN_REGIONS --body "us-east-1 us-west-2"` (space-separated; default `us-east-1`) |
| Different schedule | `cron` in the workflow |
| GovCloud partition | Repository variables: `AWS_PARTITION=aws-us-gov`, `AWS_REGION=us-gov-west-1`, `SCAN_REGIONS="us-gov-west-1 us-gov-east-1"`. Terraform: add `region = "us-gov-west-1"` to each `backend.hcl`, pass `-var region=us-gov-west-1` to every stack, and set `AWS_USE_FIPS_ENDPOINT=true` in the shell that runs it. The workflow sets `AWS_USE_FIPS_ENDPOINT=true` itself when `AWS_PARTITION=aws-us-gov` on its own AWS calls (credentials, Organizations, the S3 upload and the SES email). The Prowler scan steps run without it, an accepted decision: Prowler's boto3 would build `-fips` hosts that don't exist for some GovCloud services and lose those checks, so Prowler uses the standard endpoints. Not yet tested live in GovCloud (see [docs/PROOF.md](docs/PROOF.md)) |
| Upgrade Prowler | The version in `requirements/prowler.in`, then recompile `requirements/prowler.txt` (command in that file); review the [release notes](https://github.com/prowler-cloud/prowler/releases). Also re-sync `terraform/org-roles/templates/prowler-scan-role.yaml` with upstream `permissions/prowler-additions-policy.json` |
| Keep reports longer or shorter | `report_retention_days` in `scanner` |
| Scan only some OUs | `target_ou_ids` in `org-roles` |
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

## Security notes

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
  (see [Email reports](#email-reports-optional)). GitHub and Azure artifact storage are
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
  [Production hardening](#production-hardening)).
- Protect `main` with branch protection. Anyone who can push to it can change the workflow.
- Third-party actions are pinned to commit SHAs. Dependabot opens PRs to update them.

### Accepted risk: ProwlerScan can read some data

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

## Tests and CI

- `terraform/scanner/tests/` checks the security notes above against the
  rendered IAM policy JSON: the OIDC trust is pinned to `main` of one repo
  by immutable ID and, when `scan_workflow_path` is set, to that workflow file, `sts:AssumeRole` is limited to your organization,
  S3 writes are limited to `reports/`, and SES sending is limited to the
  configured sender and recipient, and the reports bucket is versioned. The tests plan with dummy credentials, so they need
  no AWS account (`terraform init -backend=false && terraform test`; the
  test file needs Terraform 1.11 or later).
- `tests/` covers the report email script: finding counts, muted
  findings, missing or truncated reports, HTML escaping, and the attachment size limit
  (`python -m pytest tests`). They also cover the triage script (which findings are new,
  masking, planned-context matching, refused and short replies, the fix warning patterns)
  and the eval's scoring, with Jev and Claude replaced by stubs: no network, no API key.
  They also run each PQC check against stub service clients and check its metadata
  against Prowler's rules (with Prowler installed, Prowler's own validator).
- `security-scan.yml` runs Gitleaks, Checkov and Trivy on every PR and
  weekly. Accepted Checkov findings are skipped inline with the reason.
- `bash scripts/check.sh` runs the fast checks the required CI jobs run:
  pytest, and `terraform fmt`, `validate` and `test` for each stack. Pass a
  part to run one: `python`, `bootstrap`, `scanner` or `org-roles`. It needs
  Python with `requirements/dev.txt` installed and Terraform 1.11 or later;
  `terraform init` downloads the AWS provider, but nothing calls AWS. It
  prints only failures and exits non-zero.
- For Claude Code: a Stop hook runs `scripts/check.sh` before Claude ends a
  turn in a cloud session (not locally), `.claude/settings.json` denies
  Claude's Edit tool on the hook, the settings and `scripts/check.sh` (a
  guardrail only; CI is the gate), and `REVIEW.md` guides code review.

Latest results (v1.2.0 release, 2026-12-02): pytest 509 passed, `terraform test`
9/9 and all three stacks validate, with Jev, Claude and SES stubbed and dummy AWS credentials.
CI and the security scans (Checkov, Trivy, Gitleaks, zizmor, CodeQL) pass on the release PR.
A live four-account scan with the same triage code passed end to end: the baseline came from
the previous run on `main`, the new findings were ranked by Jev and advised by Claude, and the
email was sent. The paths for unreadable reports and malformed baselines are covered by unit
tests only. GovCloud is untested.
Details: [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).
