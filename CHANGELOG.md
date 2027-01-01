# Changelog

All notable changes to this template are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/).

If you made your own copy from this template, compare your copy against
the release you started from to see what changed.

## [Unreleased]

### Fixed

- `scripts/send_report_email.py` runs when `SCAN_RESULT` is not set, as in a local `DRY_RUN`.

## [1.3.0] - 2026-12-30

The first scan after updating reports a new FAIL for every classical key,
certificate, TLS policy and Site-to-Site VPN connection in scope (RSA 2048 ACM
certificates, most load balancer listeners, VPN tunnels on AWS's default
Diffie-Hellman groups), so expect a long list of new findings in the first email.
Mute the ones you accept with `config/mutelist.yaml`.

### Added

- Post-quantum readiness checks in `checks/`, graded against NSA
  Cybersecurity Advisory PP-26-4956 ("Immediate Actions to Push Toward
  Post-Quantum", 2026-12-01): KMS key specs, ACM certificate keys, Private CA
  keys, ALB/NLB listener TLS policies, CloudFront viewer TLS, API Gateway
  custom domain TLS, and Transfer Family security policies. PQ or hybrid PQ
  passes, and the text says whether it also meets CNSA 2.0. CNSA 1.0 classical
  (RSA 3072+, P-384+, TLS 1.3 only) fails at medium as an interim step. Weaker
  keys and policies fail at high. The grading tables are in
  `checks/pqc_grading.py`.
- `vpc_vpn_connection_pqc_readiness` grades each Site-to-Site VPN connection by
  the weakest Diffie-Hellman group either tunnel accepts in IKE phase 1 or 2.
  Groups 2, 5, 14, 19 and 22-24 fail at high, and so does a tunnel with no group
  list, because AWS's default accepts them; 15-18, 20 and 21 fail at medium. The
  2026-12-30 [joint US government statement](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)
  asks for groups 22, 23 and 24 to be mitigated immediately. The check does not
  read ML-KEM additional key exchange rounds and never passes a connection. No
  new IAM permissions.
- The scan job runs these checks in a second Prowler pass per account
  (`prowler-pqc-<account>.*` in S3) and adds their findings to the main OCSF
  report, so the job summary, triage and email include them. No new IAM
  permissions: `SecurityAudit` already covers the reads. When the pass adds no
  findings for an account, the run shows a notice.
- OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`) and a
  Scorecard badge in the README. It runs weekly, on pushes to `main` and on
  demand, and publishes its results to the public Scorecard API, not to code
  scanning.
- `scripts/check.sh` runs the checks that define done: pytest (`python`);
  `terraform fmt`, `init -backend=false` and `validate` for each stack
  (`bootstrap`, `scanner`, `org-roles`); and the plan-only `terraform test`
  for `scanner`, which fails if its tests are missing. No argument runs
  everything in under a minute. The required CI jobs now call it, with the
  same job names.
- A Claude Code Stop hook (`.claude/hooks/on-stop.sh`, wired in
  `.claude/settings.json`) runs `scripts/check.sh` before Claude ends a turn
  in a cloud session and sends it back to work on failure, giving up after 3
  tries. It does nothing in local sessions.
- `REVIEW.md` for Claude Code Review and `/code-review`: what counts as
  Important in this repo, what broke before, and a cap of 5 nits.
- `.github/CODEOWNERS` lists the risky paths: workflows, Claude settings,
  Terraform IAM, dependency locks, the credentialed scripts and the checks.
- `.claude/settings.json` denies Claude's Edit tool on the hook, the
  settings files and `scripts/check.sh`. This is a guardrail only: Bash or
  Python can still write those files, so the required CI jobs are the gate.

### Changed

- The README is now a short product page. The setup steps, configuration,
  email and triage options, post-quantum checks and security notes moved to
  `docs/`, unchanged in substance.
- In GovCloud (`AWS_PARTITION=aws-us-gov`), the workflow sets
  `AWS_USE_FIPS_ENDPOINT=true` on its own AWS calls: credentials,
  Organizations, the S3 upload and the SES email. The Prowler scan steps keep
  the standard endpoints, because Prowler's boto3 would build `-fips` hosts
  that don't exist for some GovCloud services. Not yet tested live in
  GovCloud.

### Fixed

- `scripts/check.sh` now fails when the scanner stack's `terraform test` runs
  zero tests (for example a test file with no `run` blocks), not only when the
  tests directory is missing.
- `docs/CONFIGURATION.md` no longer says `target_ou_ids` limits which accounts
  are scanned. It only limits where the `ProwlerScan` role is deployed; use the
  workflow's `accounts` input to scan some accounts.

### Security

- Documented in the README and `docs/SECURITY_MODEL.md` ("Accepted risk: ProwlerScan can read some data")
  that the `ProwlerScan` role can read Lambda code and environment variables,
  CloudWatch Logs events and ECR image layers in every scanned account, why
  Prowler's checks need those grants, and that `main` and the runner role's
  trust policy must be protected accordingly.
- Recompiled `requirements/prowler.txt` so it applies the patched versions
  already in `requirements/prowler-overrides.txt`: pymongo 4.15.1 to 4.18.3
  and h2 4.3.0 to 4.4.1. This clears the open Dependabot advisories (pymongo
  heap out-of-bounds write, connection-string host injection and BSON
  out-of-bounds read; h2 duplicate Host header). The AWS scan does not use
  either package.

## [1.2.0] - 2026-12-02

Existing copies with `REPORT_EMAIL` set get a new `triage` job after
updating, and a `seen-findings` artifact kept for 30 days (hashed finding
IDs, listed per account ID). The job needs no API key and holds no AWS
credentials.

### Added

- The report email lists the findings that are new since the last scan,
  grouped by check. A new `triage` job in the scan workflow works them out
  from the previous run's `seen-findings` artifact. Without an API key they
  are listed by Prowler severity.
- Optional `TYPESAFE_API_KEY` secret: Jev (TypeSafe) ranks the new checks by
  how directly an attacker could use them.
- Optional `ANTHROPIC_API_KEY` secret: Claude gives the top 10 new checks a
  verdict, a reason and a fix. A refused or short reply is asked again one
  check at a time, and a check left without advice is marked in the email.
- A warning above a fix whose text matches a pattern for deleting or
  detaching, opening access, restoring a key or secret, replacing a whole
  policy, or stopping logging. The fixes are unreviewed text; a fix without
  a warning has not been reviewed either.
- Optional planned context: copy `config/triage-context.example.json` to
  `config/triage-context.json` to tell Claude about planned changes (a role
  name or a tag, per check). Claude is told to treat it as evidence, not
  proof.
- `scripts/eval_triage.py` and `docs/TRIAGE_EVAL.md`: an eval of Claude's
  verdicts on 56 synthetic findings, run by hand, with the results of four
  runs made in the maintainer's private copy and their limits.
- `scripts/shadow_triage.py` and `docs/TRIAGE_SHADOW_EVAL.md`: a shadow-mode
  comparison of severity-only sorting, Jev's ranking alone and Jev with
  Claude's verdicts, on real findings redacted and labelled by a second
  person: missed urgent findings, rank of first actionable finding and unsafe
  fixes that arrived without a warning, with an optional timed analyst
  exercise. The labels are frozen by hash before any model output exists.
  Run by hand; labels pending.
- Optional `config/prowler-config.yaml`: when the file exists, the scan
  passes it to Prowler as `--config-file`.
- `scripts/eval_triage.py --short-reply`: a probe, run by hand, of the
  requests that follow a short reply. It cuts one real batch reply to 2
  items and reports whether the single requests bring back the rest. It
  scores nothing. One live run passed in the maintainer's private copy.
- The warning for opening access also matches explicit openings other than
  `0.0.0.0/0`, `::/0` and `AdministratorAccess`: a public ACL, a public
  access block turned off or deleted, `--publicly-accessible`, an image or
  snapshot shared with everyone, a Lambda permission for `*`, a function URL
  without auth, a public EKS endpoint, `PowerUserAccess` and
  `IAMFullAccess`. `docs/TRIAGE_EVAL.md` lists them and what is left out.

### Fixed

- The `triage` job no longer runs into its 10-minute limit when Jev or Claude
  hangs: the ranking stops waiting after 2 minutes and the Claude request
  after about 4, each with a warning on the run. Checks Jev did not rank are
  listed last, by severity.
- When the `triage` job leaves no result, the email says that the "New since
  the last scan" section is missing and its subject ends with
  `(triage missing)`, instead of leaving the section out without a word.
- A truncated or malformed report from a failed or timed-out scan no longer
  fails the whole `triage` job: that file is skipped with a warning and its
  accounts keep their earlier seen-findings list. A failed finding of an
  unknown shape is left out on its own. The email says how many files or
  findings were left out.
- A malformed or empty previous seen-findings list counts as no baseline
  instead of failing triage on every run until the artifact expires, and the
  email then says there was no earlier scan to compare with.
- A Jev score outside its scale (including `NaN` or `Infinity`) is treated as
  a failed ranking for that check instead of removing the whole section.

### Security

- Jev (`api.typesafe.ai`) and Claude (`api.anthropic.com`) are commercial
  services outside your AWS boundary. The records sent have resource names,
  ARNs and 12-digit account IDs masked, but other identifiers in the status
  text are sent as they are. Do not set either secret for GovCloud, CUI, or
  any scan data you are not allowed to send to them.
- The `triage` job is the only job that holds the two API keys and the only
  one allowed to reach those two hosts. It holds no AWS credentials, and its
  Anthropic SDK is installed from the hash-pinned `requirements/triage.txt`.
- The `triage` job takes its baseline only from a scheduled or manual run
  whose commit is on the default branch. Before, any completed run labelled
  with the default branch's name counted, including a fork pull request from
  a branch called `main` that edited the workflow, which could hide findings
  from the "new" list.

## [1.1.0] - 2026-11-24

### Security

- New optional `scan_workflow_path` variable: when set, the runner role's
  trust policy requires the OIDC `sub` to name that workflow file on
  `main` (`...:ref:refs/heads/main:job_workflow_ref:<file>@refs/heads/main`),
  which needs `job_workflow_ref` added to the repo's OIDC subject template.
  Without it, `sub` matches any workflow file on `main`; the October 2026
  GhostAction campaign committed credential-stealing workflows to default
  branches with stolen maintainer tokens
  ([Socket](https://socket.dev/blog/ghostaction-cloud-credentials)).
  Off by default, because a wrong path or template locks the scan out of
  the role. (An earlier unreleased version used a separate
  `job_workflow_ref` condition, which IAM doesn't evaluate for GitHub
  tokens, so it would have blocked the role.)

- The scan workflow's jobs run with blocked egress (`harden-runner`): only
  GitHub, Azure artifact storage (scan and email jobs), PyPI (scan job) and
  `*.amazonaws.com` are reachable while the jobs hold AWS credentials. These
  are multi-tenant domains, so this narrows exfiltration but cannot rule it out.

- The reports bucket is versioned, with noncurrent versions expiring on the
  same schedule as reports, so a report overwritten by a workflow on `main`
  stays recoverable until then. Nothing alerts on an overwrite.

- The runner role can send SES email only to the configured `report_email`
  (`ses:Recipients`), not just only from the configured sender. This matters
  once the account leaves the SES sandbox.

- The scan job installs Prowler from `requirements/prowler.txt` with
  `--require-hashes`, so every package in its dependency tree is
  hash-checked before the job assumes a role in each account.

- New opt-in `create_kms_key` (customer-managed KMS key for the reports
  bucket, with rotation, a 30-day deletion window and an S3 bucket key) and
  `enable_access_logging` (S3 server access logs to a separate private,
  TLS-only bucket). Both default to off, so existing deployments plan with
  no changes. The README's new Production hardening section recommends both.

### Changed

- Role ARNs in the scan workflow take their partition from the optional
  `AWS_PARTITION` repository variable (default `aws`) instead of a
  hardcoded `arn:aws:`.
- The Prowler version now lives in `requirements/prowler.in`, not
  `PROWLER_VERSION` in the workflow.
- `AWS_REGION` and `SCAN_REGIONS` come from optional repository variables
  (default `us-east-1`), so changing regions or moving to GovCloud needs no
  workflow edit. The README lists the Terraform settings GovCloud also needs.

### Fixed

- The report email is still sent when one account's OCSF file is truncated
  or unreadable; that account is listed as failed.
- The report email measures the whole encoded message, body included, and
  drops the largest attachments until it fits the 40 MB SES limit. The old
  30 MiB attachment-only cap could exceed it.
- A finding without `metadata.event_code` no longer aborts the email; it is
  listed as `unknown`.
- The README no longer says scan results never reach the repo: job
  summaries, run logs and (with email on) one-day artifacts carry them. It
  now also documents the 256-account-per-run matrix limit.
- `docs/COST.md` no longer suggests making the repo public to save Actions
  minutes, which would expose findings through summaries, logs and artifacts.

## [1.0.0] - 2026-09-29

First tagged release, under the MIT license. Commits before this release
were published under Apache 2.0.

### Added
- Weekly, organization-wide Prowler scans in GitHub Actions. There is no
  always-on AWS compute, and it costs well under $1/month.
- GitHub OIDC trust pinned to `main` of one repository by immutable
  repository and owner IDs. No stored AWS keys.
- Read-only `ProwlerScan` role in every account through a service-managed
  StackSet that auto-deploys to new accounts. `sts:AssumeRole` is limited
  to the organization.
- HTML, CSV and OCSF reports in S3 under `reports/<date>/<account>/`.
- Optional SES report email with finding counts and attachments, sent
  from an optional separate verified address.
- Bootstrap stack for the Terraform state bucket.
- Tests: `terraform test` for the scanner stack, run against the rendered
  IAM policy JSON, and pytest for the report email script.
- CI: Gitleaks, Checkov and Trivy on every PR and weekly, plus CodeQL.
  Actions are pinned to commit SHAs.

### Fixed
- The state bucket denies non-HTTPS access.
- The report email finds reports when a single artifact is downloaded.

[Unreleased]: https://github.com/DustyStudy/prowler-aws-template/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/DustyStudy/prowler-aws-template/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/DustyStudy/prowler-aws-template/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/DustyStudy/prowler-aws-template/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/DustyStudy/prowler-aws-template/releases/tag/v1.0.0
