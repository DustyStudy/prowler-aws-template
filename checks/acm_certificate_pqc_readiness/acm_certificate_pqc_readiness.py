from pqc_grading import CERT_KEY_ALGORITHMS, cert_algorithm, set_status
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.acm.acm_client import acm_client


class acm_certificate_pqc_readiness(Check):
    def execute(self):
        findings = []
        for certificate in acm_client.certificates.values():
            if not (certificate.in_use or acm_client.provider.scan_unused_services):
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=certificate)
            set_status(
                report,
                CERT_KEY_ALGORITHMS.get(cert_algorithm(certificate.key_algorithm)),
                f"ACM certificate {certificate.id} for {certificate.name} uses key algorithm {certificate.key_algorithm}",
            )
            findings.append(report)
        return findings
