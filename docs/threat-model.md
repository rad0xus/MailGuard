# Threat model

## Assets

- Domain authentication configuration and locally stored posture snapshots.
- DMARC aggregate reports and sending-source observations.
- Authorized-sender inventory supplied by an administrator.
- Findings and remediation recommendations.

## Trust boundaries

- DNS responses are external input and may be unavailable, malformed or misleading.
- DMARC reports are external XML input and must be treated as untrusted.
- The JSON source inventory / IP allowlist is administrator-provided data and may be incomplete or stale.
- Future multi-tenant storage and APIs would introduce tenant-isolation and authorization boundaries; they are not part of v0.5.0.

## Threats and mitigations

| Threat | Current mitigation | Remaining work |
|---|---|---|
| XML external entity / entity expansion | `defusedxml` parser; unsafe entity regression test | Add fuzz/property-based parser tests |
| Gzip decompression bomb | 10 MB input cap enforced during read and 10 MB decompressed-output cap | Add CPU/time budget and streaming XML parsing |
| Invalid or hostile source IP values | `ipaddress` validation | Add fuzz/property-based tests |
| DNS timeout or resolver failure | Bounded DNS lifetime and distinct NXDOMAIN, NoAnswer, NoNameservers, lifetime-timeout, timeout and unexpected-error categories | Consider bounded retries and query budgets; avoid retrying permanent negative answers |
| False positive from unknown sender | Label is `unclassified`, never `malicious`; unknown-source findings are medium severity | Add owner verification and historical baselines |
| Duplicate report rows inflate alerts | Aggregate rows by canonical source IP before source-level findings | Add cross-report aggregation after report-history design |
| Misreading authentication vs disposition | Output keeps authentication, alignment and receiver disposition as separate dimensions; synthetic receiver-style fixtures exercise multiple auth results | Validate against appropriately sourced real receiver exports when available |
| Incorrect SPF conclusions | Static top-level checks are explicitly labelled; nested mechanisms are not expanded | Implement recursive RFC 7208 evaluation with test vectors |
| Malformed DNS authentication records | Structural DMARC and DKIM-key checks; conservative SPF token inspection | Expand fuzzing and standards conformance tests |
| Sensitive report exposure | No upload or external transmission in current CLI; snapshots are written to operator-selected local paths | Add retention, access control and redaction before hosted deployment |
| Snapshot tampering or confusion | Versioned JSON schema; diff requires matching domain and selector scope | Consider integrity/signing only if snapshots are later exchanged or centrally stored |
| False drift from volatile metadata | Capture timestamp is excluded from assessment comparison; TXT answers are sorted | Provider-specific DNS normalization may be needed if record ordering or formatting differs semantically |

## Out of scope

- Blocking mail or changing recipient-server behavior.
- Sending spoofed email or conducting phishing tests.
- Storing DKIM private keys.
- Claiming that authentication failures prove malicious intent.
