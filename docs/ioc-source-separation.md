# IOC source separation

| Dataset | Location | Maintainer | Automatic use |
| --- | --- | --- | --- |
| Public upstream review snapshot | `data/agentic-ai/pending_review.csv` | Scheduled public ingestion | Derives the candidate catalog |
| Public IOC and fingerprint catalog | `data/agentic-ai/agentic_ai_iocs.csv` | Generated; do not edit | Exact types only: keyless cross-reference, eligible personal VirusTotal checks, review-only STIX export; User-Agent: watchlist hunting only |
| Manual source | `data/manual-iocs/manual_iocs.csv` | Operator | None |
| Operator registry | `data/agentic-ai/approved_iocs.csv` | Operator | None |

## Add a manual indicator

Append a record to the manual source using the existing column structure.
Preserve the original provider, dates and provenance where available; do
not invent missing fields. Do not add it to the generated public catalog or
pending review file. Do not change the sealed public manifest to accept a
manual entry.

The initial split preserves the five manually supplied records from the
edited catalog on main. It restored the generated public exact-IOC catalog
(500 records at that time, before User-Agent support) and leaves the
operator registry byte-for-byte unchanged. The five manual records also
have entries in the operator registry; their existing registration is
not interpreted as approval for external disclosure or enforcement.

The manual file is separately maintained reference data: it is not an input to the
scheduled public enrichment, public STIX candidate, or TAXII collections.
It is not copied into their published artifacts. No manual-source merge,
promotion, external query, sharing or blocking is implicit. If a value is
independently supplied by the allowlisted public upstream in future, only
that independently obtained public record is eligible for the public
pipeline under its existing policy.

The repository is public on GitHub. Do not commit private or customer-restricted information. Keep restricted information
out of third-party lookups and exported bundles. A read-only GitHub deploy
key still grants read access to the whole repository, including
manual records. Do not use that key to copy the repository to an external
VM without explicit authorization for those records; use a separately
scoped public-only publication mechanism if necessary.

## Validate the separation

```bash
python -m scripts.agentic_ai.catalog_integrity verify \
  --source data/agentic-ai/pending_review.csv \
  --catalog data/agentic-ai/agentic_ai_iocs.csv \
  --status data/agentic-ai/catalog_status.json
python -m unittest discover -s tests -p 'test_*.py'
```

The public snapshot integrity check remains fail-closed. The publication
script only stages its four designated generated files. CI checks protection
of the manual source and operator registry, and synthetic regression tests
verify that private-only entries are not queried or exported. There is no
new provider, credential, quota or live request in this change.
