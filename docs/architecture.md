# Architecture

## Current data flow

```text
Domain input
    |
    v
DNS lookup layer (TXT / MX)
    |
    +--> SPF static token and modifier inspection
    |
    +--> DMARC RFC 9989 tag validation
    |
    +--> known DKIM selector/key-record validation
    |
    v
Structured posture findings
    |
    +--> Versioned local JSON snapshot
              |
              v
         Deterministic snapshot diff

DMARC XML / XML.GZ file
    |
    v
Bounded input + hardened XML parser
    |
    v
Normalized report model
    |
    v
Source-IP aggregation + JSON inventory / --allow-ip
    |
    v
Human-readable or JSON output
```

## Design decisions

- **CLI first:** the core checks remain reproducible and testable without a web stack.
- **Read-only by default:** the prototype performs DNS queries and local file analysis only. It never changes DNS or sends email.
- **Explicit DKIM selectors:** selectors are supplied by an operator because exhaustive selector discovery cannot be assumed.
- **Separate authentication from alignment:** raw SPF/DKIM authentication results and DMARC policy-evaluated alignment results are retained separately.
- **Conservative source labels:** an IP absent from an operator's inventory is `unclassified`, not `malicious`. Repeated rows are aggregated by source IP before source-level findings are emitted.
- **Separate DMARC dimensions:** raw SPF/DKIM authentication outcomes, policy-evaluated alignment outcomes, DMARC pass/fail and receiver disposition remain separate in output.
- **Operator inventory:** JSON maps canonical IP addresses to optional owner/service metadata; the legacy `--allow-ip` flag remains available.
- **Bounded XML processing:** reports are untrusted; file reads enforce a 10 MB input cap, gzip output is capped at 10 MB, and parsing uses `defusedxml`. This is not a hard CPU/time limit or streaming XML parser.
- **DNS failure taxonomy:** NXDOMAIN, NODATA/NoAnswer, no responding nameservers, lifetime timeout, timeout and unexpected resolver exceptions are represented separately. Missing data is not reported as resolver failure.
- **Portable snapshots:** DNS assessments can be saved as versioned JSON and compared later. Diffing ignores capture timestamps, requires matching domain and DKIM selector scope, and reports evidence of configuration drift without claiming compromise.
- **Deterministic output:** DNS TXT values are sorted before assessment so resolver answer ordering does not create unnecessary snapshot differences.
- **Standards-aware DMARC parsing:** duplicate tags, required version placement, policy values and current `t` semantics are checked. Unknown tags are not treated as errors because DMARC requires unknown tags to be ignored.

## Current boundaries

- SPF inspection is a static top-level analyzer, not a recursive RFC 7208 evaluator. It does not expand nested `include`/`redirect` records, macros, MX address lookups or void lookups.
- DKIM checks validate a known selector's published key-record structure. They do not discover all selectors, parse/verify a message signature, or make a cryptographic key-strength claim.
- DMARC XML parsing supports the common namespace-free aggregate-report structure. Two synthetic receiver-style fixtures exercise optional metadata, IPv4/IPv6 and multiple authentication-result elements; they are not real provider exports and do not prove universal receiver compatibility.
- DMARC report analysis trusts the receiver-reported policy-evaluated results as telemetry; it does not independently authenticate the receiver or message.

## Planned evolution

1. Add RFC 7208 recursive SPF evaluation with bounded DNS query budgets and test vectors, or integrate a well-maintained standards-aware evaluator.
2. Add provider-generated DMARC report fixtures and interoperability tests.
3. Add historical DMARC report baselines only after a defensible retention and aggregation model is designed; do not describe single-report thresholds as anomaly detection.
4. Consider an API/dashboard only after the core engine and data model stabilize.
