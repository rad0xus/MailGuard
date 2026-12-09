# MAILGUARD

**Defensive email-authentication posture assessment and DMARC aggregate-report analysis.**

MAILGUARD is a Python CLI prototype for security learners and administrators. It inspects public DNS email-authentication configuration and analyzes DMARC aggregate XML reports to surface evidence-based findings. It does not send email, modify DNS, block messages, or claim that an unknown sender is malicious.

> Status: final project snapshot (v0.5.0). Feature development for this handoff is complete. MAILGUARD remains an educational CLI prototype for DNS posture checks and offline DMARC aggregate-report analysis; it is not a complete SPF evaluator, mail gateway, or real-time anti-spam product.

## Features

- Inspect SPF and DMARC TXT records and MX records for a domain.
- Check explicitly supplied DKIM selectors without pretending selector discovery is exhaustive.
- Inspect top-level SPF mechanisms and modifiers, flag permissive `+all`, softfail, discouraged `ptr`, misplaced `all`, and potentially constrained DNS lookup budgets. This is static inspection, not recursive SPF evaluation.
- Validate DMARC tag structure, duplicate tags, policy/alignment values, RFC 9989 test mode (`t=y|n`) and historic `pct` usage.
- Validate known DKIM selector key-record structure, Base64 encoding, Ed25519 public-key length and revoked (`p=` empty) keys; this does not verify message signatures.
- Parse plain or gzip-compressed DMARC aggregate XML using a hardened XML parser and bounded decompression.
- Aggregate report rows by source IP and analyze them against an operator-maintained JSON source inventory (or the legacy repeated `--allow-ip` option).
- Save timestamped DNS posture snapshots as portable JSON and compare snapshots for deterministic configuration-drift evidence.
- Export scan and DMARC report analysis results directly to JSON files.
- Emit human-readable findings or JSON for downstream tooling.
- Include controlled sample and synthetic receiver-style reports, plus tests for malformed input, unsafe XML, gzip limits and DNS failure categories.

## Requirements

- Python 3.10+
- Network access for `scan`; report analysis works offline.

## Install

```bash
git clone https://github.com/rad0xus/mailguard-email-security.git
cd mailguard-email-security
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Usage

Assess a domain:

```bash
mailguard scan example.org
```

Check a known DKIM selector (selectors should be obtained from an authorized message/header or DNS inventory):

```bash
mailguard scan example.org --selector selector1 --selector google
```

Get JSON output or save it directly to a file:

```bash
mailguard scan example.org --json
mailguard scan example.org --output current-assessment.json
```

Save a DNS posture snapshot (include known DKIM selectors in the snapshot scope):

```bash
mailguard snapshot example.org --selector selector1 --output snapshots/example-org-2026-12-09.json
```

Compare two snapshots:

```bash
mailguard diff snapshots/before.json snapshots/after.json
mailguard diff snapshots/before.json snapshots/after.json --json
```

The diff compares assessment content and ignores capture timestamps. It requires the same domain and DKIM selector scope. Exit status is `0` when no posture differences are found, `1` when differences are found, and `2` for invalid input or file errors. A detected difference is configuration-drift evidence, not proof of compromise. Snapshot capture is an on-demand command; it does not schedule scans or retain history automatically.

Analyze the included sample report with a one-off authorized IP:

```bash
mailguard analyze-report fixtures/sample-dmarc-report.xml --allow-ip 203.0.113.10
```

Use a JSON source inventory to document authorized senders:

```bash
mailguard analyze-report report.xml --inventory docs/source-inventory.example.json
mailguard analyze-report report.xml --inventory docs/source-inventory.example.json --output report-analysis.json
```

Inventory format (IP addresses are canonicalized and duplicates are rejected):

```json
{
  "authorized_sources": [
    {"ip": "203.0.113.10", "owner": "Example messaging team", "service": "Sample fixture sender"}
  ]
}
```

The legacy `--allow-ip` option remains supported and can be combined with `--inventory`.

Analyze a compressed report:

```bash
mailguard analyze-report report.xml.gz --json
```

## What the findings mean

- **Unclassified source** means the IP was not present in the allowlist supplied to the command. It is not a maliciousness verdict.
- **DMARC failure** is derived from the aggregate report's evaluated SPF/DKIM alignment results, not from a simplistic comparison of raw SPF/DKIM authentication alone.
- Aggregate reports are periodic telemetry and are not real-time attack alerts.
- A DMARC `p=reject` record requests rejection by receivers; receiver handling is not guaranteed by this scanner.

## Current limitations

- SPF inspection is static and intentionally does not recursively evaluate DNS mechanisms, nested `include`/`redirect` records, macros, MX address expansion or void lookups. Its top-level lookup-term count is a triage hint, not an RFC 7208 evaluation result. A recursive evaluator is future work.
- DKIM checks require selectors supplied by the operator. DNS selector guessing is not exhaustive, key-record checks do not establish key strength, and this tool does not verify message signatures.
- DMARC XML parsing supports the common namespace-free aggregate-report structure. Two explicitly synthetic receiver-style fixtures test optional metadata, IPv4/IPv6 and multiple authentication-result elements. They are not real provider exports and do not establish compatibility with every receiver.
- The analyzer does not independently verify the correctness of a receiver's reported authentication results; it analyzes the report's policy-evaluated fields and records the underlying authentication results separately. Authentication-result counts are per reported authentication evaluation and may overlap when a row contains multiple identifiers.
- No reputation feeds, geolocation, lookalike-domain detection, database, web dashboard, scheduled monitoring or automated DNS changes are included in v0.5.0. DNS snapshots are manually captured local JSON files; MAILGUARD does not schedule scans, retain a snapshot database or monitor DNS continuously.
- Risk labels are triage hints, not proof of compromise. The 25% report-level DMARC failure threshold is a deterministic single-report triage rule, not historical anomaly detection. Authentication-result counts and alignment counts are separate dimensions; receiver disposition is also reported separately.

## Security notes

- XML input is parsed with `defusedxml` to mitigate entity-expansion and external-entity attacks.
- DNS errors are distinguished as `nxdomain`, `no_answer`, `no_nameservers`, `lifetime_timeout`, `timeout` or `lookup_error:<ExceptionType>`. Missing DNS data is not conflated with resolver availability failures.
- Report files have a 10 MB input and decompressed size limit. The input cap is enforced during file reading, and gzip output is capped before XML parsing. This is a size bound, not a strict CPU/time budget.
- Treat reports as untrusted data; review retention and access controls before processing organizational telemetry.
- Do not upload sensitive reports to public issue trackers.
- MAILGUARD performs read-only DNS queries and offline file analysis.

## Standards references

- [RFC 9989 — DMARC](https://www.rfc-editor.org/rfc/rfc9989.html)
- [IANA DMARC parameters and tag registry](https://www.iana.org/assignments/dmarc-parameters/dmarc-parameters.xhtml)
- [RFC 9990 — DMARC Aggregate Reporting](https://www.rfc-editor.org/rfc/rfc9990.html)
- [RFC 7208 — SPF](https://www.rfc-editor.org/rfc/rfc7208.html)
- [RFC 6376 — DKIM](https://www.rfc-editor.org/rfc/rfc6376.html), with subsequent updates including RFC 8301 and RFC 8463.

## Development

```bash
python -m pip install -e '.[dev]'
pytest
ruff check .
```

## Responsible use

Only assess domains you own or are explicitly authorized to test. MAILGUARD is a defensive assessment and analysis tool; it does not attempt to send spoofed messages or bypass mail controls.

## License

MIT. See [LICENSE](LICENSE).
