---
name: verify
description: Check a change to the Prowler template without scanning an account, by running a changed custom check on sample resources, taking a sample report through triage and the email as a file, and planning the Terraform stacks with dummy credentials in both AWS partitions. Use after changing anything under checks/, scripts/, config/ or terraform/, before opening a PR.
---

# Verify a change

Run the part that changed and show the real output and exit codes. Each part needs both sides: an input it accepts, and one it must flag, refuse or survive.

Run from the repo root, on Linux or in Git Bash. Use `python3` where `python` is missing. Verifying never runs `terraform apply` or `destroy`, never scans an account, calls no AI service and sends no email. It never needs AWS credentials, so hide yours and any API keys first:

```bash
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN TYPESAFE_API_KEY ANTHROPIC_API_KEY
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export PYTHONDONTWRITEBYTECODE=1   # a __pycache__ in checks/ would be read as a check
```

## Custom checks (`checks/`)

Needs `pytest`. Skip the install if it is there, and use a virtual environment. The helper in `tests/test_pqc_checks.py` runs the real check file on resources you make up, with stand-ins for Prowler and its AWS clients.

```bash
python -c 'import pytest' || python -m pip install --require-hashes -r requirements/dev.txt
check() { PYTHONPATH=tests python - "$1" <<'EOF'
import sys
from types import SimpleNamespace
from test_pqc_checks import Key, run_check
key = Key("k", sys.argv[1], arn="arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/k")
for r in run_check("kms_key_pqc_readiness", "kms_client", SimpleNamespace(keys=[key])):
    print(r.status, ascii(r.status_extended))
EOF
}
check ML_DSA_87   # PASS, meets CNSA 2.0
check RSA_2048    # FAIL, below CNSA 1.0
check NEW_SPEC    # MANUAL: an unknown value never passes
```

## Report to triage to email (`scripts/`)

One failed and one passed finding in Prowler's OCSF shape. Without API keys, triage lists findings by severity and calls nobody. "No planned context" on stderr is normal without `config/triage-context.json`.

```bash
t=$(mktemp -d); mkdir "$t/reports"; ocsf="$t/reports/prowler-111111111111.ocsf.json"
python - "$ocsf" <<'EOF'
import json, sys
def finding(check, status, name):
    arn = f"arn:aws-us-gov:s3:::{name}"
    return {"status_code": status, "status": "New", "severity": "High", "status_detail": f"{arn} is checked.",
            "metadata": {"event_code": check}, "finding_info": {"uid": f"{check}-{name}", "title": check},
            "risk_details": "Data exposure.", "resources": [{"uid": arn, "name": name, "type": "AwsS3Bucket"}],
            "cloud": {"account": {"uid": "111111111111"}}}
with open(sys.argv[1], "w") as f:
    json.dump([finding("s3_bucket_public_access", "FAIL", "demo-1"), finding("s3_bucket_versioning", "PASS", "demo-2")], f)
EOF
triage() { python scripts/triage_findings.py "$t/reports" "$t/$1/seen-findings.json" "$t/$2"; echo "exit $?"; }
email() {  # DRY_RUN writes the message to a file. Never run this script without it.
  DRY_RUN="$t/$1.eml" TRIAGE_FILE="$t/first/triage.json" REPORT_EMAIL=a@example.com ACCOUNTS='["111111111111"]' \
    RUN_DATE=2030-01-01 RUN_URL=https://example.com/run REPORTS_BUCKET=demo SCAN_RESULT=success python scripts/send_report_email.py "$t/reports"; echo "exit $?"
}
triage none first     # 1 new findings in 1 checks; baseline=no, exit 0
triage first second   # 0 new findings in 0 checks; baseline=yes, exit 0
email good            # DRY_RUN: wrote ...: 0 critical, 1 high across 1 accounts, exit 0
echo '[{"status_code":' > "$ocsf"   # a scan killed while writing
triage first third    # warns "Skipped prowler-111111111111.ocsf.json", exit 0
cmp "$t/first/seen-findings.json" "$t/third/seen-findings.json"; echo "exit $?"   # exit 0: the earlier list is kept
email broken          # exit 0, the message still goes out
python - "$t/broken.eml" <<'EOF'
import email, email.policy, sys
with open(sys.argv[1], "rb") as f:
    body = email.message_from_binary_file(f, policy=email.policy.default).get_body(("html",)).get_content()
print("Scan failed: no report" in body)   # True: a lost report is not shown as a clean account
EOF
```

For a change to the email, open the HTML body from `good.eml` and read it.

## Terraform (`terraform/`)

Work in a copy, so nothing is left in the repo and your own `terraform.tfvars` is not read. Only `init` needs the network.

```bash
git ls-files -z terraform | xargs -0 cp --parents -t "$t"
s="$t/terraform/scanner"; o="$t/terraform/org-roles"
terraform -chdir="$s" init -backend=false -input=false >/dev/null; echo "exit $?"   # exit 0
terraform -chdir="$s" validate -no-color; echo "exit $?"                            # exit 0
terraform -chdir="$s" test -no-color; echo "exit $?"                                # 0 failed, exit 0
# The same tests as GovCloud
sed -i 's/partition = "aws"/partition = "aws-us-gov"/; s/arn:aws:/arn:aws-us-gov:/g; s/us-east-1/us-gov-west-1/g' "$s/tests/scanner.tftest.hcl"
terraform -chdir="$s" test -no-color; echo "exit $?"                                # 0 failed, exit 0
# A hardcoded partition must fail them
sed -i 's/arn:${local.partition}:s3/arn:aws:s3/' "$s/main.tf"
terraform -chdir="$s" test -no-color; echo "exit $?"                                # failures, exit 1

mkdir "$o/tests"
cat > "$o/tests/mine.tftest.hcl" <<'EOF'
mock_provider "aws" {}
run "mine" {
  command = plan
  variables { target_ou_ids = ["ou-demo-11111111"] }
}
EOF
terraform -chdir="$o" init -backend=false -input=false >/dev/null; echo "exit $?"            # exit 0
terraform -chdir="$o" test -no-color -var scanner_account_id=111111111111; echo "exit $?"   # accepted, exit 0
terraform -chdir="$o" test -no-color -var scanner_account_id=1234; echo "exit $?"           # refused, "must be a 12-digit AWS account ID", exit 1
```

Also read a changed policy for a hardcoded `arn:aws:` and for access wider than the change needs.

## What this does not cover

- **A real scan and a sent email:** the `prowler-scan.yml` workflow in a configured private copy. `docs/PROOF.md` records those runs.
- **The checks inside Prowler itself:** the same workflow. The helper above uses stand-ins unless Prowler is installed.
- **Jev and Claude:** `eval_triage.py` and `shadow_triage.py run` make paid calls. Do not run them; the unit tests stub both services.
- **Plans and applies:** the person who deploys the template runs and reads them.

## Report

Finish with `bash scripts/check.sh` (about a minute, silent on success). Give the commands with their real output and exit codes, and name everything you did not run.
