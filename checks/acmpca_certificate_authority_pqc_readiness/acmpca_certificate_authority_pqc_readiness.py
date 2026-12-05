from pqc_grading import CERT_KEY_ALGORITHMS, cert_algorithm, set_status
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.acmpca.acmpca_client import acmpca_client


class acmpca_certificate_authority_pqc_readiness(Check):
    def execute(self):
        findings = []
        for ca in acmpca_client.certificate_authorities.values():
            if ca.status == "DELETED":
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=ca)
            set_status(
                report,
                CERT_KEY_ALGORITHMS.get(cert_algorithm(ca.key_algorithm)),
                f"AWS Private CA {ca.id} ({ca.type}) uses key algorithm {ca.key_algorithm}",
            )
            findings.append(report)
        return findings
