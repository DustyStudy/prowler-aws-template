from pqc_grading import set_status, transfer_grade
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.transfer.transfer_client import transfer_client


class transfer_server_pqc_readiness(Check):
    def execute(self):
        findings = []
        for server in transfer_client.servers.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=server)
            policy = server.security_policy_name or "<none>"
            set_status(report, transfer_grade(server.security_policy_name), f"Transfer Family server {server.id} uses {policy}")
            findings.append(report)
        return findings
