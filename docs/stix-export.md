# Offline STIX 2.1 export (milestone 1)

CTH can produce three **private, offline** STIX 2.1 bundles from the pinned,
verified catalog. This is the first development milestone, not a live TAXII
feed, and it does not modify GitHub Actions, the source catalog, or approved
IOC registry.

## Run

Use the committed catalog or an intact prepared snapshot containing
`pending_review.csv`, `agentic_ai_iocs.csv`, and `catalog_status.json`.
Every export verifies the catalog and status against the source snapshot.

```bash
python -m scripts.agentic_ai.export_stix \
  --catalog-dir data/agentic-ai \
  --output /tmp/cth-stix-export
```

Optional local inputs, obtained from the existing **private** report branches:
`--keyless-report /path/to/cross_reference_results.json` and
`--vt-report /path/to/virustotal_cross_reference_results.json --personal-vt`.
The latter explicitly limits the export to personal, non-commercial use.
Never publish VT public-API results for a commercial SOC or customer; obtain
appropriate licensing first.

Reports must identify the exact same catalog Git blob and row count. A
report for a different prepared snapshot is rejected, rather than silently
matching it to main. No reports are fetched by the exporter; use private
authorized retrieval outside this command.

## Outputs and meaning

| File | Contents |
| --- | --- |
| `candidate-observables.stix.json` | STIX Cyber-observable Objects only: IPv4, IPv6, domain, URL, MD5/SHA-1/SHA-256. Unverified values, not malicious indicators. |
| `keyless-detection-only.stix.json` | One STIX Indicator per current exact source IP match; provider, hash of source feed, match pattern, expiry, detection-only labels. |
| `vt-personal-detection-only.stix.json` | Optional separate STIX Indicator bundle for exact current positive provider results, restricted to personal use. |
| `manifest.json` | Counts by type, source Git blob, evidence file SHA-256s, export timestamp, output SHA-256s; blocking authorization count is always zero. |

An empty indicator collection is represented by a valid STIX bundle without
an `objects` property. Historical, expired, undated or absent matches do not
become Indicators. A lack of current matches does not imply safety. The
exporter's clock rechecks per-source expiry; it never extends freshness
based on repeated reads. Unverified observables never get Indicator patterns.
URLs containing query strings or fragments and private/reserved host names
are excluded; exact public IPs only, no CIDRs or behavioral fingerprints.
The export does not send requests, visit IOC URLs, or create firewall policies.

The current December 22 snapshot includes 500 candidates. 499 observables
are eligible (283 IPs, 90 domains, 57 URLs, 69 hashes); one URL with query
data is excluded.

## Validation

```bash
python -m unittest discover -s tests -p 'test_export_stix.py'
# Optional isolated dev environment (no runtime dependency for exporter)
python -m venv /tmp/cth-stix-validator
/tmp/cth-stix-validator/bin/pip install stix2-validator==3.3.2
/tmp/cth-stix-validator/bin/stix2_validator --version 2.1 --strict \
  /tmp/cth-stix-export/*.stix.json
```

Validate files locally; do not upload the private bundles to external
validators. Synthetic unit tests exercise all types, expiry, escaping,
catalog mismatch, separation, and failure before output on inconsistent
evidence. Test records are fictitious and must never be distributed.

## Continuous distribution: authenticated TAXII 2.1 lab

The [TAXII 2.1 lab prototype](taxii-lab.md) now implements local authenticated
read-only retrieval and persistence from the same verified report selectors.
The offline bundle format below is not itself the versioned server store.

SCO IDs follow the STIX 2.1 deterministic ID convention. Indicator IDs and
bundle IDs are fresh UUIDv4 in this offline prototype. **Do not publish this
prototype into a continuously polled collection** instead use the lab version store, which implements persistent Indicator IDs,
version history, evidence lifetime and retirement semantics, and incremental TAXII retrieval. The server needs
HTTPS authentication, separate collections, discovery, API root, collection
list, objects/manifest, paging, and `added_after` semantics tested with real
clients. The existing repo is private; no raw GitHub URL is a TAXII server.

Start with a personal lab and a read-only detection collection. For firewall
external lists, build separately authorized enforcement-only feeds; neither
unverified observables nor positive reputation alone authorize blocking.
Confirm each product/version and entitlement, source redistribution rights,
retention/withdrawal, and deployment scope before enabling a live consumer.
No commercial use of the personal VirusTotal feed.

References: [STIX 2.1 OASIS standard](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html),
[TAXII 2.1 OASIS standard](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html),
[Microsoft Sentinel TAXII connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-threat-intelligence-taxii),
[VirusTotal API limitations](https://docs.virustotal.com/reference/public-vs-premium-api).
