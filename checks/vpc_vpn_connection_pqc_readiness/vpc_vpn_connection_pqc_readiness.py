import dataclasses

from pqc_grading import VPN_DEFAULT_DH_GROUPS, VPN_DH_GROUPS, set_status, worst
from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.vpc.vpc_client import vpc_client


@dataclasses.dataclass
class VpnConnection:
    """What the report stores. The API response also holds the tunnels' pre-shared keys."""

    id: str
    arn: str
    region: str
    tags: list = dataclasses.field(default_factory=list)


class vpc_vpn_connection_pqc_readiness(Check):
    def execute(self):
        findings = []
        # Prowler's own vpn_connections holds only tunnel status, and drops a region whose call fails.
        for client in vpc_client.regional_clients.values():
            try:
                connections = client.describe_vpn_connections()["VpnConnections"]
            except Exception as error:
                arn = vpc_client.get_unknown_arn("vpn-connection", client.region)
                unread = VpnConnection("unknown", arn, client.region)
                report = Check_Report_AWS(metadata=self.metadata(), resource=unread)
                set_status(
                    report, None, f"Site-to-Site VPN connections in {client.region} could not be read ({type(error).__name__})"
                )
                findings.append(report)
                continue
            for vpn in connections:
                vpn_id = vpn["VpnConnectionId"]
                arn = f"arn:{vpc_client.audited_partition}:ec2:{client.region}:{vpc_client.audited_account}:vpn-connection/{vpn_id}"
                if vpn.get("State") in ("deleting", "deleted"):
                    continue
                if vpc_client.audit_resources and arn not in vpc_client.audit_resources:
                    continue
                tunnels = list((vpn.get("Options") or {}).get("TunnelOptions") or [])
                tunnels += [{}] * (2 - len(tunnels))  # every connection has two tunnels
                grades, accepted = [], []
                for number, tunnel in enumerate(tunnels, 1):
                    for phase, default in VPN_DEFAULT_DH_GROUPS.items():
                        groups = [g.get("Value") for g in tunnel.get(f"Phase{phase}DHGroupNumbers") or []]
                        grades += [VPN_DH_GROUPS.get(g) for g in groups or default]
                        listed = ", ".join(map(str, groups)) or "AWS default, which includes 2, 22, 23 and 24"
                        accepted.append(f"tunnel {number} phase {phase}: {listed}")
                report = Check_Report_AWS(
                    metadata=self.metadata(), resource=VpnConnection(vpn_id, arn, client.region, vpn.get("Tags") or [])
                )
                set_status(
                    report,
                    worst(grades),
                    f"Site-to-Site VPN {vpn_id} accepts DH groups ({'; '.join(accepted)}); "
                    "additional key exchange rounds are not read; the weakest group is graded",
                )
                findings.append(report)
        return findings
