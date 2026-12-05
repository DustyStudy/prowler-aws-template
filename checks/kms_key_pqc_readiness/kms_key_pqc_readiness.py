from pqc_grading import KMS_KEY_SPECS, set_status
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.kms.kms_client import kms_client


class kms_key_pqc_readiness(Check):
    def execute(self):
        findings = []
        for key in kms_client.keys:
            if key.manager != "CUSTOMER" or key.state in ("PendingDeletion", "PendingReplicaDeletion"):
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=key)
            set_status(report, KMS_KEY_SPECS.get(key.spec), f"KMS key {key.id} uses key spec {key.spec}")
            findings.append(report)
        return findings
