# Setup guide

From an empty copy of the template to the first scan. You need admin access to
the security account and the Organization management account.

Your AWS account IDs, report bucket and GitHub deployment configuration are
supplied here. They stay in gitignored files (`terraform.tfvars`,
`backend.hcl`) and in GitHub repository variables.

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

## Layout

| Path | Applied with | Purpose |
|---|---|---|
| `terraform/bootstrap/` | security account | S3 bucket for Terraform state (one-time, local state) |
| `terraform/scanner/` | security account | GitHub OIDC provider, runner role, reports bucket, optional budget |
| `terraform/org-roles/` | **management** account | StackSet → `ProwlerScan` in every member account, plus the management account itself |
| `.github/workflows/prowler-scan.yml` | – | Discovers accounts, scans each in parallel (max 5), uploads reports |
| `checks/` | – | Custom post-quantum readiness checks, run as a second Prowler pass per account (see [below](PQC_CHECKS.md)) |
| `config/mutelist.example.yaml` | – | Copy to `config/mutelist.yaml` to mute accepted findings |
| `config/triage-context.example.json` | – | Copy to `config/triage-context.json` to tell the optional Claude triage about planned changes |

## Steps

If your organization uses service control policies that restrict regions or
protect IAM roles, read [Service control policies](CONFIGURATION.md#service-control-policies)
first.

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

## Viewing reports

```sh
aws s3 ls s3://prowler-reports-<id>/reports/ --profile security
aws s3 cp s3://prowler-reports-<id>/reports/<date>/<account>/prowler-<account>.html . --profile security
```

`compliance/` holds per-framework CSVs (CIS, NIST, SOC 2, and others).

## Next

- [Get each scan by email](EMAIL_AND_TRIAGE.md), with new findings listed on their own
- [Scan more regions, change the schedule, mute findings](CONFIGURATION.md#common-changes)
- [Harden the defaults for production](CONFIGURATION.md#production-hardening)
