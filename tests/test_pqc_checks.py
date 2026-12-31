"""Tests for the custom PQC readiness checks in checks/. Prowler is not in the
CI test environment, so its models and service clients are replaced by stubs;
with Prowler installed the real models are used instead and the metadata goes
through Prowler's own validation. Nothing here touches AWS."""

import dataclasses
import importlib.util
import json
import pathlib
import sys
import types

import pytest

CHECKS = pathlib.Path(__file__).resolve().parent.parent / "checks"
CHECK_IDS = sorted(p.name for p in CHECKS.iterdir() if p.is_dir() and not p.name.startswith("__"))
CSA_URL = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF"

try:
    import prowler.lib.check.models  # noqa: F401

    REAL_PROWLER = True
except ImportError:
    REAL_PROWLER = False

    class _Severity(str):
        pass

    class _Meta(types.SimpleNamespace):
        pass

    class Check:
        def metadata(self):
            check_id = type(self).__name__
            return (CHECKS / check_id / f"{check_id}.metadata.json").read_text(encoding="utf-8")

    class Check_Report_AWS:
        def __init__(self, metadata, resource):
            self.check_metadata = _Meta(**json.loads(metadata))
            self.resource = resource
            self.status = ""
            self.status_extended = ""

    models = types.ModuleType("prowler.lib.check.models")
    models.Check = Check
    models.Check_Report_AWS = Check_Report_AWS
    models.Severity = types.SimpleNamespace(medium="medium", high="high")
    for name in ("prowler", "prowler.lib", "prowler.lib.check"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["prowler.lib.check.models"] = models

sys.path.insert(0, str(CHECKS))
import pqc_grading  # noqa: E402


def _severity(report):
    sev = report.check_metadata.Severity
    return getattr(sev, "value", sev)


def run_check(check_id, client_attr, client):
    """Import checks/<id>/<id>.py with a stub service client and run it."""
    service = check_id.split("_")[0]
    client_module = f"prowler.providers.aws.services.{service}.{service}_client"
    if not REAL_PROWLER:
        parts = client_module.split(".")
        for i in range(1, len(parts)):
            sys.modules.setdefault(".".join(parts[:i]), types.ModuleType(".".join(parts[:i])))
    stub = types.ModuleType(client_module)
    setattr(stub, client_attr, client)
    saved = sys.modules.get(client_module)
    sys.modules[client_module] = stub
    try:
        path = CHECKS / check_id / f"{check_id}.py"
        spec = importlib.util.spec_from_file_location(f"pqc_test_{check_id}", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return getattr(module, check_id)().execute()
    finally:
        if saved is None:
            sys.modules.pop(client_module, None)
        else:
            sys.modules[client_module] = saved


def outcomes(reports):
    return [(r.status, _severity(r) if r.status == "FAIL" else None) for r in reports]


PASS = ("PASS", None)
WARN = ("FAIL", "medium")
FAIL = ("FAIL", "high")
MANUAL = ("MANUAL", None)


@dataclasses.dataclass
class Key:
    id: str
    spec: str
    manager: str = "CUSTOMER"
    state: str = "Enabled"
    arn: str = "arn:aws:kms:us-east-1:111111111111:key/k"
    region: str = "us-east-1"


@dataclasses.dataclass
class Cert:
    id: str
    key_algorithm: str
    in_use: bool = True
    name: str = "example.com"
    arn: str = "arn:aws:acm:us-east-1:111111111111:certificate/c"
    region: str = "us-east-1"


@dataclasses.dataclass
class CA:
    id: str
    key_algorithm: str
    status: str = "ACTIVE"
    type: str = "ROOT"
    arn: str = "arn:aws:acm-pca:us-east-1:111111111111:certificate-authority/ca"
    region: str = "us-east-1"


@dataclasses.dataclass
class Listener:
    protocol: str
    ssl_policy: str = None


@dataclasses.dataclass
class LB:
    name: str
    listeners: dict
    listener_discovery_failed: bool = False
    arn: str = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/lb/1"
    region: str = "us-east-1"


@dataclasses.dataclass
class Distribution:
    id: str
    minimum_protocol_version: str = None
    default_certificate: bool = False
    arn: str = "arn:aws:cloudfront::111111111111:distribution/d"
    region: str = "us-east-1"


@dataclasses.dataclass
class Domain:
    name: str
    security_policy: str = ""
    arn: str = "arn:aws:apigateway:us-east-1::/domainnames/api.example.com"
    region: str = "us-east-1"


@dataclasses.dataclass
class Server:
    id: str
    security_policy_name: str = ""
    protocols: list = dataclasses.field(default_factory=list)
    arn: str = "arn:aws:transfer:us-east-1:111111111111:server/s"
    region: str = "us-east-1"


def test_kms_grades_by_key_spec_and_skips_aws_managed_and_deleting_keys():
    keys = [
        Key("pq87", "ML_DSA_87"),
        Key("pq65", "ML_DSA_65"),
        Key("kem", "ML_KEM_768"),
        Key("aes", "SYMMETRIC_DEFAULT"),
        Key("rsa4k", "RSA_4096"),
        Key("p384", "ECC_NIST_P384"),
        Key("rsa2k", "RSA_2048"),
        Key("p256", "ECC_NIST_P256"),
        Key("k1", "ECC_SECG_P256K1"),
        Key("ed", "ECC_NIST_EDWARDS25519"),
        Key("sm2", "SM2"),
        Key("new", "SOMETHING_NEW"),
        Key("aws", "RSA_2048", manager="AWS"),
        Key("gone", "RSA_2048", state="PendingDeletion"),
    ]
    reports = run_check("kms_key_pqc_readiness", "kms_client", types.SimpleNamespace(keys=keys))
    assert outcomes(reports) == [PASS, PASS, PASS, PASS, WARN, WARN, FAIL, FAIL, FAIL, FAIL, FAIL, MANUAL]
    assert "meets CNSA 2.0" in reports[0].status_extended
    assert "not CNSA 2.0" in reports[1].status_extended
    assert "PP-26-4956 §2, Appendix Table II" in reports[4].status_extended


def test_acm_accepts_both_spellings_and_skips_unused_certificates():
    certs = {
        str(i): c
        for i, c in enumerate(
            [
                Cert("a", "RSA-2048"),
                Cert("b", "EC_prime256v1"),
                Cert("c", "EC-secp384r1"),
                Cert("d", "RSA_3072"),
                Cert("e", "RSA-1024"),
                Cert("f", "EC_secp521r1"),
                Cert("unused", "RSA-2048", in_use=False),
            ]
        )
    }
    client = types.SimpleNamespace(certificates=certs, provider=types.SimpleNamespace(scan_unused_services=False))
    reports = run_check("acm_certificate_pqc_readiness", "acm_client", client)
    assert outcomes(reports) == [FAIL, FAIL, WARN, WARN, FAIL, WARN]

    client.provider.scan_unused_services = True
    assert len(run_check("acm_certificate_pqc_readiness", "acm_client", client)) == 7


def test_private_ca_grades_ml_dsa_and_skips_deleted():
    cas = {
        c.id: c
        for c in [
            CA("87", "ML_DSA_87"),
            CA("44", "ML_DSA_44"),
            CA("384", "EC_secp384r1"),
            CA("2k", "RSA_2048"),
            CA("sm2", "SM2"),
            CA("old", "RSA_2048", status="DELETED"),
        ]
    }
    reports = run_check(
        "acmpca_certificate_authority_pqc_readiness",
        "acmpca_client",
        types.SimpleNamespace(certificate_authorities=cas),
    )
    assert outcomes(reports) == [PASS, PASS, WARN, FAIL, FAIL]
    assert "meets CNSA 2.0" in reports[0].status_extended
    assert "not CNSA 2.0" in reports[1].status_extended


def _lb(name, *policies, protocol="HTTPS"):
    return LB(name, {f"l{i}": Listener(protocol, p) for i, p in enumerate(policies)})


def test_elbv2_grades_the_weakest_tls_listener():
    lbs = {
        lb.name: lb
        for lb in [
            _lb("cnsa2", "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07"),
            _lb("pq", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09"),
            _lb("nlb", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", protocol="TLS"),
            _lb("tls13", "ELBSecurityPolicy-TLS13-1-3-2021-06", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"),
            _lb("mixed", "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", "ELBSecurityPolicy-2016-08"),
            _lb("pq-tls10", "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09"),
            _lb("res", "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"),
            _lb("rfc9151", "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07"),
            _lb("rfc9151-ext0", "ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07"),
            _lb("interop2", "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07"),
            _lb("http-only", None, protocol="HTTP"),
            LB("unread", {}, listener_discovery_failed=True),
        ]
    }
    reports = run_check("elbv2_listener_pqc_readiness", "elbv2_client", types.SimpleNamespace(loadbalancersv2=lbs))
    assert outcomes(reports) == [PASS, PASS, PASS, WARN, FAIL, FAIL, FAIL, WARN, FAIL, PASS, MANUAL]
    assert "not CNSA 2.0" in reports[9].status_extended
    assert "could not be read" in reports[10].status_extended
    assert "meets CNSA 2.0" in reports[0].status_extended
    assert "ELBSecurityPolicy-2016-08" in reports[4].status_extended


def test_cloudfront_grades_minimum_protocol_and_default_certificate():
    dists = {
        d.id: d
        for d in [
            Distribution("a", "TLSv1.3_2025"),
            Distribution("b", "TLSv1.2_2021"),
            Distribution("c", "TLSv1.1_2016"),
            Distribution("d", "TLSv1", default_certificate=True),
            Distribution("e", "TLSv1.4_2030"),
        ]
    }
    reports = run_check(
        "cloudfront_distribution_pqc_readiness", "cloudfront_client", types.SimpleNamespace(distributions=dists)
    )
    assert outcomes(reports) == [PASS, PASS, FAIL, FAIL, MANUAL]
    assert "default certificate" in reports[3].status_extended


def test_apigateway_grades_security_policy():
    domains = [
        Domain("pq.example.com", "SecurityPolicy_TLS13_1_2_PQ_2025_09"),
        Domain("pfs.example.com", "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09"),
        Domain("tls13.example.com", "SecurityPolicy_TLS13_1_3_2025_09"),
        Domain("legacy.example.com", "TLS_1_2"),
        Domain("enhanced12.example.com", "SecurityPolicy_TLS13_1_2_2021_06"),
        Domain("none.example.com", ""),
        Domain("edge.example.com", "SecurityPolicy_TLS13_2025_EDGE"),
        Domain("edge12.example.com", "SecurityPolicy_TLS12_PFS_2025_EDGE"),
    ]
    reports = run_check(
        "apigateway_domain_name_pqc_readiness", "apigateway_client", types.SimpleNamespace(domain_names=domains)
    )
    assert outcomes(reports) == [PASS, PASS, WARN, FAIL, FAIL, FAIL, WARN, FAIL]
    assert "<none>" in reports[5].status_extended


def test_transfer_grades_security_policy():
    servers = {
        s.id: s
        for s in [
            Server("a", "TransferSecurityPolicy-2025-03"),
            Server("b", "TransferSecurityPolicy-FIPS-2025-03"),
            Server("c", "TransferSecurityPolicy-PQ-SSH-Experimental-2023-04"),
            Server("d", "TransferSecurityPolicy-SshAuditCompliant-2025-02"),
            Server("sftp", "TransferSecurityPolicy-2025-03", [types.SimpleNamespace(value="SFTP")]),
            # The ML-KEM is SSH key exchange only: FTPS/AS2 use classical TLS, FTP is cleartext.
            Server("ftps", "TransferSecurityPolicy-2025-03", [types.SimpleNamespace(value="FTPS")]),
            Server("as2", "TransferSecurityPolicy-AS2Restricted-2025-07", ["AS2"]),
            Server("mixed", "TransferSecurityPolicy-2025-03", ["SFTP", "FTP"]),
        ]
    }
    reports = run_check("transfer_server_pqc_readiness", "transfer_client", types.SimpleNamespace(servers=servers))
    assert outcomes(reports) == [PASS, PASS, FAIL, FAIL, PASS, FAIL, FAIL, FAIL]
    assert "for SFTP, FTP" in reports[7].status_extended


def _tunnel(phase1=(20,), phase2=(20,)):
    return {
        "Phase1DHGroupNumbers": [{"Value": g} for g in phase1],
        "Phase2DHGroupNumbers": [{"Value": g} for g in phase2],
        "PreSharedKey": "do-not-report",
    }


def _vpn(name, *tunnels, state="available"):
    options = {"TunnelOptions": list(tunnels)}
    return {"VpnConnectionId": name, "State": state, "Options": options, "CustomerGatewayConfiguration": "do-not-report"}


def _vpc_client(*regions, audit_resources=()):
    """regions: (name, response), where response is a list of connections or an exception to raise."""

    def client(region, response):
        def describe_vpn_connections():
            if isinstance(response, Exception):
                raise response
            return {"VpnConnections": response}

        return types.SimpleNamespace(region=region, describe_vpn_connections=describe_vpn_connections)

    return types.SimpleNamespace(
        regional_clients={region: client(region, response) for region, response in regions},
        audited_partition="aws-us-gov",
        audited_account="111111111111",
        audit_resources=list(audit_resources),
        get_unknown_arn=lambda kind, region: f"arn:aws-us-gov:ec2:{region}:111111111111:{kind}/unknown",
    )


def _run_vpn(*connections):
    return run_check("vpc_vpn_connection_pqc_readiness", "vpc_client", _vpc_client(("us-gov-west-1", list(connections))))


@pytest.mark.parametrize(
    "group, expected",
    [(g, FAIL) for g in (2, 5, 14, 19, 22, 23, 24)]
    + [(g, WARN) for g in (15, 16, 17, 18, 20, 21)]
    # ML-KEM and numbers AWS may add later must not pass.
    + [(g, MANUAL) for g in (35, 36, 37, 99, None)],
)
def test_vpn_grades_each_dh_group(group, expected):
    tunnel = _tunnel([group], [group])
    assert outcomes(_run_vpn(_vpn("vpn-1", tunnel, tunnel))) == [expected]


def test_vpn_grades_the_weakest_group_of_both_tunnels_and_phases():
    reports = _run_vpn(
        _vpn("one-bad-tunnel", _tunnel(), _tunnel(phase1=[20, 24])),
        _vpn("phase2-only", _tunnel(phase2=[5]), _tunnel()),
        _vpn("unknown-and-interim", _tunnel(phase1=[20, 36]), _tunnel()),
        _vpn("unknown-and-broken", _tunnel(phase1=[36, 2]), _tunnel()),
    )
    assert outcomes(reports) == [FAIL, FAIL, MANUAL, FAIL]
    assert "tunnel 2 phase 1: 20, 24" in reports[0].status_extended
    assert "tunnel 1 phase 2: 5" in reports[1].status_extended


def test_vpn_without_a_group_list_grades_the_aws_default():
    no_phase2 = {"Phase1DHGroupNumbers": [{"Value": 20}]}
    reports = _run_vpn(
        _vpn("empty-lists", _tunnel([], []), _tunnel([], [])),
        _vpn("one-unrestricted-phase", _tunnel(), no_phase2),
        _vpn("one-tunnel-returned", _tunnel()),
        _vpn("no-tunnel-options"),
        {"VpnConnectionId": "no-options", "State": "available"},
        {"VpnConnectionId": "null-options", "State": "pending", "Options": None},
    )
    assert outcomes(reports) == [FAIL] * 6
    assert "tunnel 2 phase 2: AWS default, which includes 2, 22, 23 and 24" in reports[1].status_extended
    for groups in pqc_grading.VPN_DEFAULT_DH_GROUPS.values():
        assert {2, 22, 23, 24} <= set(groups)


def test_vpn_skips_deleted_connections_and_resources_out_of_scope():
    assert _run_vpn(_vpn("a", _tunnel([2]), state="deleted"), _vpn("b", _tunnel([2]), state="deleting")) == []

    arn = "arn:aws-us-gov:ec2:us-gov-west-1:111111111111:vpn-connection/{}"
    client = _vpc_client(("us-gov-west-1", [_vpn("in"), _vpn("out")]), audit_resources=[arn.format("in")])
    (report,) = run_check("vpc_vpn_connection_pqc_readiness", "vpc_client", client)
    if REAL_PROWLER:
        assert (report.resource_id, report.resource_arn, report.region) == ("in", arn.format("in"), "us-gov-west-1")
    else:
        assert report.resource.arn == arn.format("in")


def test_vpn_region_that_cannot_be_read_is_manual_and_does_not_hide_the_others():
    client = _vpc_client(("us-gov-east-1", PermissionError("denied")), ("us-gov-west-1", [_vpn("vpn-1")]))
    reports = run_check("vpc_vpn_connection_pqc_readiness", "vpc_client", client)
    assert outcomes(reports) == [MANUAL, FAIL]
    assert "us-gov-east-1 could not be read (PermissionError)" in reports[0].status_extended


def test_vpn_report_leaves_out_the_pre_shared_keys():
    (report,) = _run_vpn(_vpn("vpn-1", _tunnel(), _tunnel()))
    assert "do-not-report" not in repr(vars(report))


def test_worst_orders_grades():
    assert pqc_grading.worst(["cnsa2", "pq", "interim"]) == "interim"
    assert pqc_grading.worst(["pq", None]) is None
    assert pqc_grading.worst([None, "broken"]) == "broken"


@pytest.mark.parametrize("check_id", CHECK_IDS)
def test_metadata_follows_prowler_rules_and_cites_the_advisory(check_id):
    folder = CHECKS / check_id
    assert (folder / "__init__.py").exists()
    assert (folder / f"{check_id}.py").exists()
    meta = json.loads((folder / f"{check_id}.metadata.json").read_text(encoding="utf-8"))
    assert meta["CheckID"] == check_id
    assert check_id.startswith(meta["ServiceName"] + "_")
    assert len(meta["CheckTitle"]) <= 150 and not meta["CheckTitle"].startswith("Ensure")
    assert len(meta["Description"]) <= 400 and len(meta["Risk"]) <= 400
    assert meta["Severity"] == "high"
    assert "NSA CSA PP-26-4956 §" in meta["Notes"]
    assert CSA_URL in meta["AdditionalURLs"]
    # Prowler rejects a recommendation URL outside Prowler Hub and the scan step fails.
    assert meta["Remediation"]["Recommendation"]["Url"] in ("", None) or meta["Remediation"]["Recommendation"]["Url"].startswith("https://hub.prowler.com/")
    if REAL_PROWLER:
        from prowler.lib.check.models import CheckMetadata

        CheckMetadata.parse_file(folder / f"{check_id}.metadata.json")


def test_every_check_folder_is_in_the_scan_workflow():
    workflow = (CHECKS.parent / ".github" / "workflows" / "prowler-scan.yml").read_text(encoding="utf-8")
    assert "--checks-folder checks" in workflow
    assert 'PYTHONPATH: ${{ github.workspace }}/checks' in workflow
