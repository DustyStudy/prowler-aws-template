"""Post-quantum (PQC) readiness grades for the custom checks in this folder.

Source: NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions to Push
Toward Post-Quantum" (2026-12-01). Section numbers below are the advisory's.

  cnsa2    PASS          meets the CNSA 2.0 targets: ML-KEM-1024, ML-DSA-87,
                         AES-256, SHA-384/512
  pq       PASS          post-quantum, hybrid PQ or quantum-resistant, but not
                         CNSA 2.0 (X25519MLKEM768, ML-DSA-44/65, HMAC-SHA-256)
  interim  FAIL, medium  CNSA 1.0 classical: RSA 3072/4096, P-384/P-521, MODP DH
                         of 3072 bits or more, or a TLS 1.3-only policy
                         [§2, Appendix Table II]
  broken   FAIL, high    RSA 2048, P-256, secp256k1, SM2, EdDSA, IKE groups 2, 5,
                         14, 19 and 22-24, TLS below 1.2, or TLS 1.2 with suites
                         outside CNSA 1.0 [§1, §2]
  None     MANUAL        an unknown KMS key spec, certificate algorithm, CloudFront
                         policy or VPN DH group, or listeners or VPN connections
                         that could not be read. Unknown ELB, API Gateway and
                         Transfer policies grade broken.

A TLS policy that offers hybrid ML-KEM grades pq even though it still offers
classical groups to clients without PQ support; one that allows TLS 1.0 or 1.1
grades broken even if it offers ML-KEM.

Prowler copies only the check folders into its package, so this file is not
copied: the scan workflow puts this folder on PYTHONPATH.
"""

from prowler.lib.check.models import Severity

KMS_KEY_SPECS = {
    "SYMMETRIC_DEFAULT": "cnsa2",  # AES-256-GCM
    "HMAC_384": "cnsa2",
    "HMAC_512": "cnsa2",
    "ML_DSA_87": "cnsa2",
    "ML_KEM_1024": "cnsa2",
    "HMAC_224": "pq",
    "HMAC_256": "pq",
    "ML_DSA_44": "pq",
    "ML_DSA_65": "pq",
    "ML_KEM_512": "pq",
    "ML_KEM_768": "pq",
    "RSA_3072": "interim",
    "RSA_4096": "interim",
    "ECC_NIST_P384": "interim",
    "ECC_NIST_P521": "interim",
    "RSA_2048": "broken",
    "ECC_NIST_P256": "broken",
    "ECC_SECG_P256K1": "broken",
    "ECC_NIST_EDWARDS25519": "broken",
    "SM2": "broken",
}

# ACM certificates and Private CA keys, after cert_algorithm() normalizes the name.
CERT_KEY_ALGORITHMS = {
    "ML_DSA_87": "cnsa2",
    "ML_DSA_44": "pq",
    "ML_DSA_65": "pq",
    "RSA_3072": "interim",
    "RSA_4096": "interim",
    "EC_SECP384R1": "interim",
    "EC_SECP521R1": "interim",
    "RSA_1024": "broken",
    "RSA_2048": "broken",
    "EC_PRIME256V1": "broken",
    "SM2": "broken",
}

# ALB and NLB listeners. Every other ELB policy allows TLS 1.2 with AES-128
# suites or an older protocol, so anything not listed and not TLS 1.3-only is broken.
ELB_POLICIES = {
    # Pure ML-KEM-1024, ALB only. INTEROP2 also allows TLS 1.2, which has no ML-KEM.
    "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07": "cnsa2",
    "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07": "pq",
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09": "pq",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09": "pq",
    # Offer ML-KEM but allow TLS 1.0.
    "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09": "broken",
    "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09": "broken",
    # RFC 9151 (CNSA 1.0): TLS 1.2 with AES-256-GCM ECDHE suites and P-384 only.
    # Its Ext0 and INTEROP variants add RSA key exchange or P-256, so they stay broken.
    "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07": "interim",
}
ELB_TLS13_ONLY_PREFIX = "ELBSecurityPolicy-TLS13-1-3-"

# CloudFront offers X25519MLKEM768 and SecP256r1MLKEM768 on every TLS 1.3
# connection, and every policy enables TLS 1.3, so the minimum version decides.
CLOUDFRONT_POLICIES = {
    "TLSv1.3_2025": "pq",
    "TLSv1.2_2025": "pq",
    "TLSv1.2_2021": "pq",
    "TLSv1.2_2019": "pq",
    "TLSv1.2_2018": "pq",
    "TLSv1.1_2016": "broken",
    "TLSv1_2016": "broken",
    "TLSv1": "broken",
    "SSLv3": "broken",
}

APIGATEWAY_POLICIES = {
    "SecurityPolicy_TLS13_1_2_PQ_2025_09": "pq",
    "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09": "pq",
    "SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09": "pq",
    "SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09": "pq",
    "SecurityPolicy_TLS13_1_2_Ext2_PQ_2025_09": "pq",
    "SecurityPolicy_TLS13_1_2_Ext2_FIPS_PQ_2025_09": "pq",
    "TLS_1_0": "broken",
    "TLS_1_2": "broken",
    "SecurityPolicy_TLS13_2025_EDGE": "interim",  # edge-optimized, TLS 1.3 only
}
APIGATEWAY_TLS13_ONLY_PREFIX = "SecurityPolicy_TLS13_1_3_"

# Hybrid ML-KEM SSH key exchange (mlkem768x25519-sha256 and others). Every
# other Transfer Family policy offers only classical key exchange.
TRANSFER_PQ_POLICIES = {
    "TransferSecurityPolicy-2025-03",
    "TransferSecurityPolicy-FIPS-2025-03",
    "TransferSecurityPolicy-AS2Restricted-2025-07",
}

# Site-to-Site VPN, by IKE group number. NIST disallows 2, 5 and 22-24 for new keys:
# https://csrc.nist.gov/projects/crypto-transitions/timelines
# ML-KEM (35-37) is left out, so it grades None: the pinned botocore does not
# return the additional key exchange rounds, where AWS adds ML-KEM to a tunnel.
VPN_DH_GROUPS = {
    2: "broken",  # MODP 1024
    5: "broken",  # MODP 1536
    14: "broken",  # MODP 2048; CNSA 1.0 starts at 3072
    15: "interim",  # MODP 3072
    16: "interim",  # MODP 4096
    17: "interim",  # MODP 6144
    18: "interim",  # MODP 8192
    19: "broken",  # P-256
    20: "interim",  # P-384
    21: "interim",  # P-521
    22: "broken",  # MODP 1024, FIPS 186-type parameters
    23: "broken",  # MODP 2048, FIPS 186-type parameters
    24: "broken",  # MODP 2048, FIPS 186-type parameters
}

# What a tunnel accepts, by IKE phase, when the API returns no group list:
# https://aws.amazon.com/blogs/networking-and-content-delivery/new-site-to-site-vpn-connections-will-default-to-recommended-cryptography/
# shortcut: connections created from 2027-03-01 default to group 20 only; if AWS
# returns no list for those either, they grade broken until their groups are set.
VPN_DEFAULT_DH_GROUPS = {1: [2, *range(14, 25)], 2: [2, 5, *range(14, 25)]}


def cert_algorithm(name):
    """ACM reports RSA-2048 or RSA_2048, EC-prime256v1 or EC_prime256v1."""
    return (name or "").upper().replace("-", "_")


def elb_grade(policy):
    if policy in ELB_POLICIES:
        return ELB_POLICIES[policy]
    return "interim" if (policy or "").startswith(ELB_TLS13_ONLY_PREFIX) else "broken"


def apigateway_grade(policy):
    if policy in APIGATEWAY_POLICIES:
        return APIGATEWAY_POLICIES[policy]
    return "interim" if (policy or "").startswith(APIGATEWAY_TLS13_ONLY_PREFIX) else "broken"


def transfer_grade(policy, protocols=()):
    # The ML-KEM in these policies is SSH key exchange only: FTPS and AS2 still
    # use classical TLS and FTP is cleartext. A server with no protocols listed is SFTP.
    if set(protocols or ["SFTP"]) - {"SFTP"}:
        return "broken"
    return "pq" if policy in TRANSFER_PQ_POLICIES else "broken"


GRADE_ORDER = ["broken", None, "interim", "pq", "cnsa2"]  # worst first


def worst(grades):
    return min(grades, key=GRADE_ORDER.index)


_OUTCOME = {
    "cnsa2": ("PASS", None, "which meets CNSA 2.0"),
    "pq": ("PASS", None, "which is post-quantum or quantum-resistant but not CNSA 2.0"),
    "interim": (
        "FAIL",
        Severity.medium,
        "which is CNSA 1.0 classical: acceptable only as an interim step before "
        "ML-KEM/ML-DSA (NSA CSA PP-26-4956 §2, Appendix Table II)",
    ),
    "broken": (
        "FAIL",
        Severity.high,
        "which is quantum-vulnerable and below CNSA 1.0 (NSA CSA PP-26-4956 §1, §2)",
    ),
}
_UNKNOWN = ("MANUAL", None, "which these checks do not grade yet; review it by hand")


def set_status(report, grade, subject):
    """Fill a Prowler report from a grade. subject reads like 'KMS key x uses RSA_2048'."""
    status, severity, text = _OUTCOME.get(grade, _UNKNOWN)
    report.status = status
    report.status_extended = f"{subject}, {text}."
    if severity:
        report.check_metadata.Severity = severity
