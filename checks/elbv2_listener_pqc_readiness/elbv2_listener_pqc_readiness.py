from pqc_grading import elb_grade, set_status, worst
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.elbv2.elbv2_client import elbv2_client


class elbv2_listener_pqc_readiness(Check):
    def execute(self):
        findings = []
        for lb in elbv2_client.loadbalancersv2.values():
            if lb.listener_discovery_failed:
                report = Check_Report_AWS(metadata=self.metadata(), resource=lb)
                set_status(report, None, f"ELBv2 {lb.name} listeners could not be read")
                findings.append(report)
                continue
            policies = sorted(
                {listener.ssl_policy or "<none>" for listener in lb.listeners.values() if listener.protocol in ("HTTPS", "TLS")}
            )
            if not policies:
                continue
            report = Check_Report_AWS(metadata=self.metadata(), resource=lb)
            set_status(
                report,
                worst([elb_grade(p) for p in policies]),
                f"ELBv2 {lb.name} TLS listeners use {', '.join(policies)}; the weakest is graded",
            )
            findings.append(report)
        return findings
