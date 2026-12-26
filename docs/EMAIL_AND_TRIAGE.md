# Email reports and triage (optional)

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

## New findings, ranked by Jev (optional)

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

## Verdicts and fixes from Claude (optional)

To have Claude give the top 10 new checks a verdict (fix now, schedule, accept risk, likely false positive), a short reason and a CLI or Terraform fix in the email, add an [Anthropic API](https://platform.claude.com) key:

```sh
gh secret set ANTHROPIC_API_KEY
```

- One request per run to Claude Sonnet 5.5 (`claude-sonnet-5-5`), with the same masked records Jev gets plus each check's count and Jev exposure score. The list of accounts a check failed in is not sent. The request allows the API's server-side fallback, so a request Claude declines may be answered by another Claude model.
- If Claude refuses that request, each check is asked again on its own, so text in one finding cannot remove the advice for the others: up to 11 requests in that run, and at most 75 seconds more (cost in [docs/COST.md](COST.md)). A finding Claude also refuses on its own is marked in the email: its text may contain instructions, so read it in the report.
- If Claude's reply leaves checks out, those checks are asked again on their own in the same way and within the same limits (one such round per run, so still at most 11 requests). A check that still has no advice is marked in the email.
- **Planned changes.** Copy `config/triage-context.example.json` to `config/triage-context.json` and list the changes you planned: an exact IAM role name or an exact tag key and value, each for named checks only, with a note you write. When new findings of such a check match, Claude also gets the note and how many matched, so a planned teardown or emergency-access role is not reported as an accident. This feature sends only the note and the counts; the masked record may still contain tag text that Prowler put in the status. Anyone who can set a tag or create a role in an account can make a finding match, so Claude is told to treat it as evidence, not proof: it should schedule a confirmation with you, not dismiss the finding and not revert the change. Remove a rule when its change is done. A missing or invalid file means no context.
- The SDK is installed from the hash-pinned `requirements/triage.txt`; the job may also reach `api.anthropic.com` and PyPI.
- **The fixes are unreviewed text from a model.** They use placeholders such as `<resource>`; check a fix before running it. A fix that matches a text pattern for deleting or detaching, opening access, restoring a key or secret, replacing a whole policy, or stopping logging gets a warning above it. A fix without a warning has not been reviewed either.
- Without the secret, or if the call fails any other way, the email has no advice.

How often those verdicts dismiss a finding that matters can be measured with `scripts/eval_triage.py`, on synthetic findings. It is run by hand and needs your own API key; see [docs/TRIAGE_EVAL.md](TRIAGE_EVAL.md) for the results so far and their limits. [docs/TRIAGE_SHADOW_EVAL.md](TRIAGE_SHADOW_EVAL.md) describes a shadow-mode comparison of severity-only sorting, Jev alone and Jev with Claude on real, redacted findings labelled by a second person; its labels are pending.
