# Fast-path IOC candidate feed — REVIEW ONLY

This is the minimal release path for importing **unverified** upstream
IOC candidates into a dedicated Microsoft Sentinel watchlist. It does
not alter the approved IOC master, permit automatic blocking, or label
any candidate as malicious.

## Two importable CSVs

The existing **Agentic AI IOC review** workflow (manual
\`workflow_dispatch\` on \`main\`) now adds a second artifact named
\`sentinel-unverified-review-candidates\`, containing:

| File | Purpose |
|---|---|
| \`sentinel_review_iocs.csv\` | Unique, structurally valid IP, domain, URL and hash candidates |
| \`sentinel_review_ips.csv\` | Subset of globally routable IPv4/IPv6 candidates |
| \`feed_report.json\` | Source SHA-256, type counts, CSV hashes, no-approval status |

The existing full \`pending_review.csv\` still preserves every context
or fingerprint record, including opaque strings, user agents,
filenames, ports and network ranges. These are intentionally excluded
from the exact-match IOC export.

CSV columns: \`Indicator\`, \`IndicatorType\`, \`Framework\`,
\`ReportedDate\`, \`VerificationStatus\`, \`Maliciousness\`,
\`RecommendedAction\`. The publication/claim date is **not** a
last-seen time and does not establish current reputation.

## Immediate manual workflow

1. Open
   https://github.com/MIT-SOC-CTH/CTH/actions/workflows/update-agentic-iocs.yml
2. Select **Run workflow**, choose \`main\` and start the run.
3. When it completes successfully, open the run's **Artifacts**.
4. Download \`sentinel-unverified-review-candidates\` and extract the CSVs.
5. Verify \`feed_report.json\` counts and SHA-256 checksums against the
   files before using them. If the upstream feed has changed, counts
   need not match the 2026-12-20 pinned snapshot.

**GitHub scheduling has not yet reliably triggered; run manually
until diagnosed.** This workflow's updated export step is proposed
in PR and becomes available on \`main\` only after review and merge.

## Sentinel import (analyst-reference scope)

1. Open **Microsoft Defender portal > Microsoft Sentinel >
   Configuration > Watchlist**, select **New**.
2. Alias: \`AgenticIOCReview\` (or \`AgenticIPReview\` for IP-only).
3. Source: **Local file**; format **CSV with header**; header offset
   zero. Upload one of the generated files.
4. Select column **Indicator** as the **Search Key**.
5. Create the watchlist. Verify its imported row count and spot-check
   several values; do not turn on analytics/custom detections based
   only on this list.

Official reference:
https://learn.microsoft.com/en-us/azure/sentinel/watchlists-create

**Operational limit:** CSV import places the data into Sentinel as
*reference data* only. It does not automatically synchronize future
changes from GitHub; updates must be re-imported or automated through
a separately reviewed Azure integration. Watchlist entries can persist
even when upstream candidates are removed or become stale, so
replacement/reconciliation is essential.

## Gate before operational alerting

Require independent current observations, maliciousness verification,
last-seen timestamps, a documented false-positive/expiration policy,
and explicit human approval. In particular, generic IP ranges, public
cloud, hashlookup known-file entries and source-code fingerprints are
**not** malicious merely because they occur in this upstream list.
No Azure credentials, rules, automation or network enrichment are
needed for this export.
