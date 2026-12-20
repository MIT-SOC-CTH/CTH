# ARTEX / Storm-0940: controlled original-source ingestion

Last reviewed: **2026-12-20**. Scope: **historical infrastructure
observations only**. This is a first-party research **citation metadata**
collection, not an automated reputation-API lookup, current malicious
reputation verdict, independently verified ARTEX attribution or production
IOC master list.

## Sources and original-observation boundaries

The source allowlist is `config/primary_report_sources.json`, and the
curated references are `data/agentic-ai/artex_report_claims.json`.
No original article bodies, screenshots, third-party bulk datasets or
response payloads are copied into this repository.

| Organization | First-party research | What can be concluded |
|---|---|---|
| Microsoft Threat Intelligence | [October 21 report](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) | Own observed password spray involving `144.172.64.99` October 10–14, plus campaign-linked IPs `.60`, `.128`. Microsoft attributes its broader campaign to Storm-0940 using ARTEX; this is not fresh validation of any IP. |
| Okta Threat Intelligence | [November 6 advisory](https://www.okta.com/blog/threat-intelligence/agentic-attack-tools-used-to-accelerate-reconnaissance-of-identi/) | Own observed identity activity involving `144.172.64.60`, `.99`, `.128` October 9–23. Explicitly cannot attribute **every** observed attack to ARTEX. |
| Expel | [October 21 investigation](https://expel.com/blog/storm-0940-artex-attacks-connectwise-app-abuse-and-okta-sign-ups/) | Own customer Okta telemetry involving `144.172.64.99` October 13–14. Shared IP is the **only** Storm-0940 link; does not establish ARTEX use. Article later updated December 11; this does not refresh observation time. |
| Huntress | [ConnectWise response](https://www.huntress.com/blog/vendor-credential-enables-unauthorized-access) | Own Entra activity on `144.172.64.128` October 15 and password spray involving `.99` October 10–14. This independent telemetry does not independently establish AI/ARTEX involvement. |
| Wiz Research | [October 22 research](https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) | Original reporting on `104.194.150.21` and `167.88.172.97`. The three `144.172.64.x` entries explicitly **cite Microsoft's attribution** and must not be counted as additional primary sources. |

Microsoft, Okta, Expel and Huntress independently observed infrastructure,
but not necessarily the same behavior or use of the ARTEX framework.
Distinct organizations are counted only as **historical first-hand
observations** of the *same exact IP*. This is a narrower assertion than
`independent_verified_groups`, which remains **zero** pending analyst
validation and active-evidence checks.

## Data and trust guarantees

`scripts/agentic_ai/enrichment/original_report_ingest.py` validates
each curated claim against **exact source URL, publisher, fixed publication
date, source role, cited upstream origin and candidate identity**. It rejects
duplicate source+indicator assertions, inaccessible/non-global indicator
types, future timestamps, unknown source names and attempts to relabel a
Wiz citation as original Wiz observation.

Observation end dates, when explicitly documented, drive the seven-day
historical network freshness policy. When absent, the *publication date*
is used as a labelled **proxy**, never as a verified last-seen timestamp.
Retrieval today does not restart a validity window.

Each accepted audit record states:
- Original source identity versus secondary citation.
- Observed-through date, its basis and calculated expiry.
- Publisher URL and a short passage locator without copied report text.
- Current maliciousness verification: **false**.
- Independent framework verification: **false**.
- Redistribution of source body: **false**.

The pilot additionally writes `original_source_audit.jsonl`. Its
`report.json` includes `original_report_ingestion` counts and
`historical_candidates_with_two_claimed_original_groups`. Two
candidates have at least two distinct historical original-reporting
groups; no IOCs are marked current or approved.

## Reproduce the evidence and exports

```bash
python -m scripts.agentic_ai.enrichment.artex_pilot \
  --input data/agentic-ai/pending_review.csv \
  --output /tmp/artex-reviewed-sources \
  --as-of 2026-12-20T00:00:00+00:00
python -m unittest discover -s tests -p 'test_*.py'
```

The workflow `.github/workflows/artex-pilot-review.yml` automatically
runs on changes to PR #7 and uploads the historical review outputs (including
`original_source_audit.jsonl`) as a seven-day artifact.

No live provider API calls occur. License-sensitive commercial/free
reputation services remain **disabled**; this work reviews and cites public
first-party research without redistributing article text. It does not grant
permission to scrape, republish a feed, or use a service beyond its terms.

The Sentinel/Defender KQL and `sentinel_review.csv` remain explicitly
**HUNT ONLY**. They must not be imported as approved or blocking
indicators, and the live production IOC master remains unchanged.
