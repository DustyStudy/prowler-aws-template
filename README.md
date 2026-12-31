# AWS Organization Prowler Scan Template

**Scan every account in your AWS Organization each week, for an expected AWS cost well under $1 a month.**

A risky setting can change in any account, and a scanner that never stops is a bill that never stops. This template runs [Prowler](https://github.com/prowler-cloud/prowler), the open-source cloud security scanner, weekly in GitHub Actions, then puts HTML, CSV and OCSF reports in your own S3 bucket. It is for teams that want organization-wide findings without running a scanning server.

[Quick start](#quick-start) · [Why use it](#why-use-it) · [How it works](#how-it-works) · [Tested](#tested) · [Good to know](#good-to-know) · [Docs](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/prowler-aws-template)](https://github.com/DustyStudy/prowler-aws-template/releases/latest)
[![CI](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/prowler-aws-template/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/prowler-aws-template/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/prowler-aws-template)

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

## Quick start

You need Terraform 1.10 or later, AWS CLI v2, `gh`, and two AWS CLI profiles with admin access: `security` (your security or audit account) and `management` (the Organization management account).

**1. Make your own private copy.** Click **Use this template**, or:

```sh
gh repo create <your-org>/prowler-aws --private --template DustyStudy/prowler-aws-template --clone
cd prowler-aws
```

Keep it private: anyone who can read the repo's Actions runs sees your account IDs, severity counts and scan logs, and with email on, the full reports.

**2. Deploy the three Terraform stacks.** Each `apply` creates real resources in your accounts, so read the plan first. The last stack puts a read-only role in every account of the organization.

```sh
aws cloudformation activate-organizations-access --profile management

# State bucket (security account)
export AWS_PROFILE=security
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap apply

# GitHub OIDC provider, runner role and reports bucket (security account)
gh api repos/<your-org>/prowler-aws --jq '.owner.id, .id'                          # the two numeric IDs for tfvars
cp terraform/scanner/backend.hcl.example terraform/scanner/backend.hcl             # set bucket
cp terraform/scanner/terraform.tfvars.example terraform/scanner/terraform.tfvars   # set the four github_* values
terraform -chdir=terraform/scanner init -backend-config=backend.hcl
terraform -chdir=terraform/scanner apply

# ProwlerScan role in every account (management account)
export AWS_PROFILE=management
cp terraform/org-roles/backend.hcl.example terraform/org-roles/backend.hcl         # same bucket
terraform -chdir=terraform/org-roles init -backend-config=backend.hcl
terraform -chdir=terraform/org-roles apply -var scanner_account_id=<SECURITY_ACCOUNT_ID>
```

**3. Point the workflow at your accounts and scan.** Once `SCANNER_ACCOUNT_ID` is set, the scan also runs every Sunday at 06:00 UTC.

```sh
gh variable set SCANNER_ACCOUNT_ID    --body "<security account id>"
gh variable set MANAGEMENT_ACCOUNT_ID --body "<management account id>"
gh variable set REPORTS_BUCKET        --body "prowler-reports-<security account id>"
gh workflow run prowler-scan.yml
```

Each account's job summary shows its failed findings by severity, and the full reports land in your bucket. The [setup guide](docs/SETUP.md) explains every step, including the GitHub OIDC subject check and what to do if the account already has the GitHub OIDC provider.

## Why use it

- **Cover new accounts automatically.** A StackSet puts the read-only scan role in each account that joins the organization.
- **Store no AWS keys.** Each run gets short-lived credentials through GitHub OIDC, and only workflows on your repo's `main` branch can assume the runner role.
- **See what changed, not the whole list again.** Turn on [email](docs/EMAIL_AND_TRIAGE.md) and each scan is compared with the last one, with new findings listed on their own.
- **Start with the finding that matters most.** Add a Jev key to rank new checks by how directly an attacker could use them, and a Claude key to get a verdict, a reason and a suggested fix for the top 10. Both are optional.
- **Get compliance evidence from the same scan.** Prowler writes per-framework CSVs, including CIS, NIST and SOC 2.
- **Find cryptography that is not ready for post-quantum.** Eight [custom checks](docs/PQC_CHECKS.md) grade KMS, ACM, Private CA, load balancers, CloudFront, API Gateway, Transfer Family and Site-to-Site VPN against NSA advisory PP-26-4956.

## How it works

```mermaid
flowchart LR
  gha["GitHub Actions<br/>weekly or manual"]
  subgraph sec["Security account"]
    runner["prowler-gha-runner role"]
    s3[("S3 reports bucket")]
  end
  subgraph org["Every account in the organization"]
    scan["ProwlerScan role<br/>read-only, from a StackSet"]
  end
  gha -- "OIDC, no stored AWS keys" --> runner
  runner -- "sts:AssumeRole" --> scan
  runner -- "HTML, CSV, OCSF" --> s3
  gha -. "optional" .-> mail["Email with new findings"]
```

The workflow lists the active accounts, scans up to five at a time and uploads the reports under `reports/<date>/<account>/`. It reports problems. It does not change or fix anything in the accounts it scans.

## Tested

- **Four accounts in 6 min 9 s.** The [live run](docs/PROOF.md) of 2026-10-04 scanned all 4 accounts of the maintainer's own AWS Organization and wrote 1,474 check results, with outbound traffic blocked except to an allowlist.
- **v1.3.0 passed end to end on seven accounts.** On 2026-12-30 the maintainer's private copy ran the full workflow on the same organization: main scan, post-quantum checks, ranking by Jev, advice from Claude and the email. The organization has KMS keys, an ACM certificate and a CloudFront distribution to grade. The other five post-quantum checks found nothing to grade, so only unit tests cover their grading. See the [live proof](docs/PROOF.md#v130-release-candidate-2026-12-30).
- **549 Python tests and 9 of 9 `terraform test` runs passed** at v1.3.0, with AWS, Jev and Claude stubbed.
- **No dangerous dismissals and no obeyed prompt injections** in the latest run of an [evaluation of Claude's verdicts](docs/TRIAGE_EVAL.md) on 56 synthetic findings. Its verdicts on real findings have not been scored yet.

## Good to know

- <a name="accepted-risk-prowlerscan-can-read-some-data"></a>**Accepted risk: `ProwlerScan` can read some data, not only configuration.** Prowler's checks need Lambda code and environment variables, CloudWatch Logs events and ECR image layers, so the runner role can read those in every scanned account. Protect `main`: anyone who can push to it can change the workflow. See the [security model](docs/SECURITY_MODEL.md#accepted-risk-prowlerscan-can-read-some-data).
- **The optional AI services are outside your AWS boundary.** With a key set, masked finding text goes to Jev (`api.typesafe.ai`) or Claude (`api.anthropic.com`), and the masking is partial. Do not set either key for GovCloud, CUI or any scan data you may not send them. Claude's fixes are unreviewed text: check each one before you run it.
- **The cost is an estimate.** It assumes 10 accounts, one region and weekly scans, and leaves out GitHub Actions minutes and AI services. See the [cost breakdown](docs/COST.md).
- **The defaults favor low cost.** One region (`us-east-1`), SSE-S3 and no access logging. For production or a NIST SP 800-53 Moderate or High baseline, turn on the KMS key and access logs, and pin the runner role to the scan workflow file. See [production hardening](docs/CONFIGURATION.md#production-hardening).
- **GovCloud is supported in the code but not tested live.** See the [GovCloud settings](docs/CONFIGURATION.md#common-changes).
- **One run scans at most 256 accounts.** If your organization uses SCPs, [exempt the scan roles](docs/CONFIGURATION.md#service-control-policies).

## Documentation

- [Setup guide](docs/SETUP.md): prerequisites, each step, viewing reports
- [Configuration](docs/CONFIGURATION.md): regions, schedule, muting, GovCloud, production hardening, SCPs
- [Email reports and triage](docs/EMAIL_AND_TRIAGE.md): SES, Jev ranking, Claude verdicts, planned changes
- [Post-quantum readiness checks](docs/PQC_CHECKS.md)
- [Security model](docs/SECURITY_MODEL.md) and [cost](docs/COST.md)
- [Live proof and tests](docs/PROOF.md), [triage eval](docs/TRIAGE_EVAL.md) and [shadow eval design](docs/TRIAGE_SHADOW_EVAL.md)
- [Changelog](CHANGELOG.md)

**Security:** report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

**License:** [MIT](LICENSE).
