# IOC Repository: candidate catalog and release workflow

**Current as-of snapshot (2026-12-20):** 2,017 upstream review records,
including 500 exact-match IOC candidates (283 public IPs). No indicators
have been independently approved as malicious.

## Files maintained in this repository

| Path | Purpose | Validation |
| --- | --- | --- |
| [agentic_ai_iocs.csv](../data/agentic-ai/agentic_ai_iocs.csv) | Main repository IOC candidate catalog: IP, domain, URL, hash and User-Agent fingerprints; every row `pending_review` | Structurally valid, **unverified**, not an approved blocklist |
| [pending_review.csv](../data/agentic-ai/pending_review.csv) | Full 2,017-record upstream review snapshot, including fingerprint/context rows | Unverified |
| [approved_iocs.csv](../data/agentic-ai/approved_iocs.csv) | Separately protected approved-only registry | Currently header-only; zero verified approvals |
| [candidate_state.json](../data/agentic-ai/candidate_state.json) | Persistent lifecycle state | Review-only |

The name `agentic_ai_iocs.csv` is an **operational candidate catalog**,
not evidence of maliciousness. Its 17-column structure preserves framework,
source, reported date and status, and all rows have `status=pending_review`,
`recommended_action=review_only` and blank validated confidence fields.
`reported` is a source report/claim date, **not** an observed-last-seen date.

## Platform-neutral export

Every successful manual or scheduled IOC review workflow also generates:
- `review_iocs.csv` — compact IOC candidate metadata.
- `review_ips.csv` — public IP subset.
- `review_iocs.jsonl` — one normalized candidate per JSON record.
- `feed_manifest.json` — source SHA-256, exported file checksums, counts
  and approval status.

These neutral files are uploaded as GitHub Actions artifact
`platform-neutral-review-ioc-feed` for download. The regular
`operational-review-report` includes the full review snapshot,
lifecycle state and the generated master catalog.

## Refresh workflow

1. Go to [Agentic AI IOC review](https://github.com/MIT-SOC-CTH/CTH/actions/workflows/update-agentic-iocs.yml).
2. Select **Run workflow**, branch `main`, and execute.
3. The workflow fetches the upstream source once, validates and compares it,
   and generates both the full pending review and the candidate catalog.
4. If upstream changes, the publish job opens/updates
   `automation/agentic-ioc-review` PR containing only the snapshot,
   candidate state, candidate catalog and status manifest. **Merge this PR after review** to
   update `main`.
5. If nothing changed, the catalog remains identical and no PR is needed.

Scheduled refresh runs every six hours at **00:17, 06:17, 12:17 and 18:17 UTC**
(**05:47, 11:47, 17:47 and 23:47 Sri Lanka time**). GitHub has delivered
scheduled events, but GitHub Actions cron runs can still be delayed or missed.
Use **Run workflow** as a fallback when needed. Neither scheduled nor manual
execution automatically commits new upstream data to `main` without review.

## Guardrails

The approved IOC registry `approved_iocs.csv` is never written by the
collection/publishing workflow. Generated review metadata is not a malicious
verdict, and none of the CSVs authorizes auto-blocking or detection.
Promotion to the approved registry requires a separate, verified analyst
decision. The repository is public; evaluate source licensing and
publication exposure before making it public.

**Local reproduction:**
```bash
python -m scripts.agentic_ai.publish_candidate_catalog \
  --input data/agentic-ai/pending_review.csv \
  --output /tmp/agentic_ai_iocs.csv
python -m scripts.agentic_ai.export_ioc_feed \
  --input data/agentic-ai/pending_review.csv \
  --output /tmp/review-feed
python -m unittest discover -s tests -p 'test_*.py'
```

## Machine-readable catalog status and drift verification

The committed [`catalog_status.json`](../data/agentic-ai/catalog_status.json)
summarizes the **exact version published on this branch**: source record
count, candidate count, public IP count, type breakdown and Git blob hashes
for the committed source snapshot and IOC catalog. It also declares
`unverified_pending_review`, `unknown` maliciousness, and that
`reported` is **not** a last-seen timestamp.

Validate the repository locally without external API requests:

```bash
python -m scripts.agentic_ai.catalog_integrity verify \
  --source data/agentic-ai/pending_review.csv \
  --catalog data/agentic-ai/agentic_ai_iocs.csv \
  --status data/agentic-ai/catalog_status.json
```

When upstream data changes, the workflow creates and seals a replacement
status alongside the updated snapshot, catalog and candidate state. The bot
PR must update all four files together. A changed source with a stale or
tampered catalog will fail verification; hard-coded historical candidate
counts no longer block legitimate additions or removals. The source-quality
safety guard rejects an empty valid snapshot or a greater than 20% decline
in structurally valid records; it is a provisional completeness check, not
an independent maliciousness verdict.

**Reminder:** A successful refresh only confirms format and provenance
tracking, not maliciousness. Human review is required before any indication
may enter the separate approved registry. The temporary five-minute
scheduler diagnostic workflow has been removed now that scheduled
executions have been observed; monitor normal IOC refresh run history
for continued delivery.

## Automatic keyless TI cross-reference

The six-hour scheduled and manual refresh now compares the sealed, newly
prepared catalog locally with the fixed public [DShield feed](https://isc.sans.edu/feeds_doc.html)
and [blocklist.de feed](https://www.blocklist.de/en/export.html). No API key,
candidate submission, sample retrieval or indicator connection is involved.
PR CI runs only offline tests, not these downloads. Repeated refreshes
are limited to once per hour for these two public feeds, including after
a source failure when a report was published.

The workflow publishes the redacted, machine-readable **[cross_reference_results.json](https://github.com/MIT-SOC-CTH/CTH/blob/automation/ti-crossref-results/cross_reference_results.json)**
to a dedicated automation report branch (created on the first eligible
run), as well as a seven-day Actions artifact named `public-feed-review-report`.
That branch contains only the JSON report and never writes to main or the
approved registry. Its `catalog_git_blob_sha1` identifies the prepared
snapshot evaluated, which can be newer than the committed main catalog
while an upstream review PR is pending. Compare it with catalog_status.json.

Exact matches in a current feed are automatically recorded as `ti_matched`
with no analyst review to record the provider's assertion. DShield uses
a 24-hour file-age ceiling and blocklist.de a two-hour ceiling. Unavailable,
stale and undated sources are reported explicitly; no match is not evidence
of safety. Partial results replace prior results with explicit source
failures rather than silently carrying forward old positives. The GitHub
job's successful publication means a report was written, not necessarily
that both sources were available/current; inspect its `passed` and
`all_feeds_current` fields and completion time. This is IP-only, not
attribution or approval for blocking. File freshness ceilings are explicit in source `file_fresh_until` and match `provider_file_fresh_until`; consumers must recheck these timestamps rather than treating an old report as current.

## Development and repository hygiene

There is one active production/CI workflow, **Agentic AI IOC review**.
Its prepare job runs unit tests and fetches the upstream snapshot once.
On PRs only, an additional offline integration job tests model migration,
cache behavior and a bounded mock hash-enrichment sample against the
committed snapshot. It does not fetch upstream or contact providers again.
The disabled historical publication-permission diagnostic and standalone
duplicate CI workflows were retired; production authorization is handled
by the existing scoped publish jobs and regression tests. The disabled
CIRCL dispatch stub remains to support the separate draft development pilot.

Generated reports, local Python caches, and local environment files belong
outside Git; the new .gitignore excludes these paths. The published CSVs,
catalog status, candidate lifecycle state, separate approved registry,
source configuration, and [third-party notice](agentic-ai-third-party-notices.md)
remain tracked. Do not open untrusted CSV directly in spreadsheet software
without formula-safe import; never visit indicator URLs.

## Optional VirusTotal stage

A separately gated [scheduled VirusTotal adapter](virustotal-scheduled.md)
can cross-reference explicitly cleared public IPs, SHA-256/MD5 hashes,
domains and URLs. It is disabled by default, and the prepared catalog,
keyless TI report and approved registry are independent of its execution.
