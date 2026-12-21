# Offline TI provider snapshots (development-only)

This pipeline processes **previously obtained, license-reviewed** intelligence
records. It never calls provider APIs and does not download indicator URLs.

## Ingestion contract

Use one JSON object per line in a UTF-8 JSONL file:

```json
{"schema_version":1,"provider":"licensed_provider","indicator_type":"domain","indicator":"example.invalid","framework":"artex","result":"association","record_id":"provider-record-123","origin_group":"original-publisher-report-id","source_url":"https://example.org/report","observed_at":"2026-12-19T00:00:00+00:00","retrieved_at":"2026-12-19T12:00:00+00:00","expires_at":"2026-12-21T00:00:00+00:00"}
```

This is an **illustrative schema only**, not an ARTEX IOC or a real provider
assessment. Every provider MUST be manually configured under
`config/offline_provider_snapshots.json` with:

- `offline_ingest_enabled: true`, `license_status: eligible` or `eligible_context_only`,
  source hostname allowlist, allowed types/results and approved
  license/attribution details. The committed configuration has **all providers
  disabled**; a valid manifest by itself is never sufficient authorization.
- License terms must be reviewed before enabling a provider; the word
  `eligible` in a local test config does not establish rights to use a
  commercial API, access live feeds or redistribute records.
- Reject unknown candidates, credentials in URLs, mismatched source hosts,
  bad timestamps, duplicate record identifiers, non-global IPs, source
  types not supported by the provider or TTL longer than the local policy.
  Limits are 5 MB and a configurable maximum record count.

Observations expire **from their observed timestamp**, not when we fetch or
rediscover them. IPv4/IPv6 and URL: 7 days; domain: 30 days; hash: 365
days. An explicit expiry is required; it cannot extend the local ceiling.

## Separate axes: heuristics, not confidence

- `malicious` source claims increment provisional maliciousness **signal points**.
- `association` source claims increment provisional framework
  attribution points.
- `known_file` means an observed file hash exists in a dataset, not
  that it is malicious.
- `benign` and `contradicted` claims are retained as conflicts.
  No evidence never means benign.
- Repeated providers or reports claiming the **same original source** do
  not multiply the points. One claimed group: 60; two or more distinct
  claimed groups: 100 on each axis **independently**. A scored reference's
  hostname and path must map to the same claimed origin for a candidate,
  even across providers or the two scoring axes. Query strings, fragments
  and trailing slashes do not make the same report independent. Conflicting
  origin labels reject the snapshot for analyst correction; matching labels
  still do not verify source independence.

These numbers are intentionally **not statistically calibrated confidence
scores**. The provider-supplied origin group is unverified. All assessments
return **0 verified independent groups**, `pending_review`, no approval,
no promotion and no block, even if the provisional points reach 100.
The test suite verifies these protections for two-source, duplicate,
conflicting, expired and known-file scenarios.

## Integration with ARTEX review

Once a licensed offline snapshot is locally available, use:

```bash
python -m scripts.agentic_ai.enrichment.artex_pilot \
  --input data/agentic-ai/pending_review.csv \
  --output /tmp/artex-provider-triage \
  --as-of 2026-12-20T00:00:00+00:00 \
  --provider-snapshot /path/to/reviewed-provider-snapshot.jsonl \
  --snapshot-policy /path/to/approved-offline-policy.json
```

The extra `offline_provider_assessments.jsonl` contains only candidate assessment
summaries and evidence counts, not the original copyrighted responses.
The `report.json` includes the number of offline source records ingested.
No automated license change, live network access or approved IOC master
publication occurs. Synthetic fixtures test the full path in CI.

**Release gates:** human review of provider license and source attribution,
authorized per-provider request budget if live collection is proposed,
verification of independent original observations, calibration of both
confidence axes, explicit analyst approval, Sentinel/Defender schema
testing and a separate production rollout decision.
