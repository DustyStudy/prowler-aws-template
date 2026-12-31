# Post-quantum readiness checks

`checks/` holds eight custom Prowler checks that grade cryptography against NSA
Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum*
(2026-12-01). Each check's metadata cites the advisory sections it applies.

| Grade | Prowler result | Examples |
|---|---|---|
| Post-quantum, CNSA 2.0 | PASS | KMS `ML_DSA_87`/`ML_KEM_1024`/AES-256, Private CA `ML_DSA_87`, ALB `ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07` (ML-KEM-1024, TLS 1.3 only) |
| Post-quantum, not CNSA 2.0 | PASS, text says "not CNSA 2.0" | KMS `ML_DSA_44/65`, ELB and API Gateway `*-PQ-2025-09` and Transfer Family `*-2025-03` on SFTP-only servers (hybrid ML-KEM-768), CloudFront `TLSv1.2_2018` or later |
| CNSA 1.0 classical, interim only [§2, Appendix Table II] | FAIL, medium | RSA 3072/4096, P-384/P-521, VPN DH groups 15-18, 20 and 21, TLS 1.3-only classical policies, ELB `ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07` (TLS 1.2 with CNSA 1.0 suites only) |
| Below CNSA 1.0 [§1, §2] | FAIL, high | RSA 2048, P-256, secp256k1, SM2, Ed25519, VPN DH groups 2, 5, 14, 19 and 22-24, TLS 1.0/1.1, TLS 1.2 policies without ML-KEM, PQ policies that still allow TLS 1.0, CloudFront's default certificate |
| Unknown, or unreadable | MANUAL | A KMS key spec, certificate algorithm or CloudFront policy AWS added later, any other VPN DH group number (including ML-KEM 35-37), or load balancer listeners or VPN connections that could not be read. An unknown ELB, API Gateway or Transfer policy fails at high instead |

| Check | Resource |
|---|---|
| `kms_key_pqc_readiness` | KMS customer managed keys (not pending deletion) |
| `acm_certificate_pqc_readiness` | ACM certificates in use (all of them with Prowler's `--scan-unused-services`) |
| `acmpca_certificate_authority_pqc_readiness` | Private CA root and subordinate CAs |
| `elbv2_listener_pqc_readiness` | ALB HTTPS and NLB TLS listeners, one finding per load balancer for its weakest policy |
| `cloudfront_distribution_pqc_readiness` | CloudFront viewer security policy |
| `apigateway_domain_name_pqc_readiness` | API Gateway custom domain names |
| `transfer_server_pqc_readiness` | Transfer Family servers. The ML-KEM is SSH key exchange only, so servers with FTPS, AS2 or FTP fail |
| `vpc_vpn_connection_pqc_readiness` | Site-to-Site VPN connections (not deleting or deleted), one finding per connection for the weakest Diffie-Hellman group either tunnel accepts in IKE phase 1 or 2 |

How the grading reads AWS's documentation:

- A TLS policy that offers hybrid ML-KEM passes even though it still offers classical
  groups (P-256, X25519) to clients without PQ support; otherwise nothing could pass.
  CloudFront offers `X25519MLKEM768` on every TLS 1.3 connection and every policy
  enables TLS 1.3, so its minimum version decides. Prowler's own
  `cloudfront_distributions_pqc_tls_enabled` is stricter: it passes only `TLSv1.3_2025`.
- AWS's PQ TLS policies use ML-KEM-768, not CNSA 2.0's ML-KEM-1024. Only the ALB
  `CNSA2` policies use ML-KEM-1024, and the `INTEROP2` one also allows TLS 1.2, so only
  `INTEROP1` grades CNSA 2.0.
- ACM offers no post-quantum certificate key yet, so every ACM certificate grades
  interim at best.
- VPN tunnels are graded by the weakest group they accept, because AWS evaluates the
  customer gateway's proposals
  [starting with the lowest configured value](https://docs.aws.amazon.com/vpn/latest/s2svpn/VPNTunnels.html).
  Groups 2, 5 and 22-24 are ones
  [NIST disallows](https://csrc.nist.gov/projects/crypto-transitions/timelines) for new
  keys (primes under 2048 bits, or FIPS 186-type parameters), and the
  [2026-12-30 joint statement](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)
  names 22, 23 and 24 as needing immediate mitigation. Group 14 (2048-bit) and 19
  (P-256) are below CNSA 1.0, which starts at 3072-bit MODP and P-384.
- When the API returns no group list for a tunnel phase, the check assumes AWS's
  default for connections created before 2027-03-01,
  [groups 2, 14-24 in phase 1 and 2, 5, 14-24 in phase 2](https://aws.amazon.com/blogs/networking-and-content-delivery/new-site-to-site-vpn-connections-will-default-to-recommended-cryptography/),
  and fails it at high. Connections created from that date default to group 20. The
  API does not return a creation date, so set the groups explicitly to have those
  graded by their real list.
- The VPN check never passes a connection. AWS adds ML-KEM to a tunnel as additional
  key exchange rounds, and the pinned botocore 1.40.61 drops those response fields, so
  a tunnel on group 20 plus ML-KEM still fails at medium: confirm the rounds by hand
  and mute the finding. ML-KEM listed as a DH group (35-37) is MANUAL.
- Not checked: IAM server certificates (the API does not return the key algorithm).
  No GovCloud documentation confirms that the PQ policies or ML-DSA keys are
  available there. The checks grade by name, so they work in either partition.

Prowler 5.45.0 also ships its own pass/fail PQC checks for ELB, CloudFront, API
Gateway, Transfer Family, Private CA and IAM Roles Anywhere trust anchors, which run in the main pass. The custom checks add
the advisory's interim tier and cover KMS, ACM and Site-to-Site VPN key exchange.

**How they run.** The scan job runs a second Prowler pass with `--checks-folder checks`
and `-c <the folder names>`, because `--checks-folder` on the main pass would turn off
Prowler's default run and with it the `compliance/` CSVs. The second pass writes
`prowler-pqc-<account>.{csv,html}` next to the main report in S3, and its OCSF
findings are appended to `prowler-<account>.ocsf.json` (not kept separately, so nothing counts them twice), so the job summary, triage and
email count them. The emailed HTML report is the main pass only. The extra pass needs
no new permissions (`SecurityAudit` covers the reads) and took 20 to 28 seconds per account in the [v1.3.0 live run](PROOF.md#v130-release-candidate-2026-12-30).
`checks/pqc_grading.py` is not a check: the workflow puts `checks/` on `PYTHONPATH`
so the checks can import it. When AWS adds a policy or key spec, add it there.
