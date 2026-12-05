from pqc_grading import apigateway_grade, set_status
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.apigateway.apigateway_client import apigateway_client


class apigateway_domain_name_pqc_readiness(Check):
    def execute(self):
        findings = []
        for domain in apigateway_client.domain_names:
            report = Check_Report_AWS(metadata=self.metadata(), resource=domain)
            policy = domain.security_policy or "<none>"
            set_status(report, apigateway_grade(domain.security_policy), f"API Gateway custom domain {domain.name} uses {policy}")
            findings.append(report)
        return findings
