from pqc_grading import CLOUDFRONT_POLICIES, set_status
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.cloudfront.cloudfront_client import cloudfront_client


class cloudfront_distribution_pqc_readiness(Check):
    def execute(self):
        findings = []
        for distribution in cloudfront_client.distributions.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=distribution)
            if distribution.default_certificate:
                # The default *.cloudfront.net certificate pins the policy to TLSv1.
                set_status(report, "broken", f"CloudFront distribution {distribution.id} uses the default certificate (TLSv1)")
            else:
                policy = distribution.minimum_protocol_version
                set_status(report, CLOUDFRONT_POLICIES.get(policy), f"CloudFront distribution {distribution.id} uses {policy}")
            findings.append(report)
        return findings
