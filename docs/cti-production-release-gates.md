# CTI-to-Hunt Release Gate (review only)

**Scope:** PR #7 adds tooling to generate analyst triage packets and historical
Sentinel/Defender hunting *candidates*. It does **not** authorize promotion to
the approved IOC master, deployment as analytics rules, or automatic blocking.

## Evidence tiers

| Tier | What the evidence establishes | Permitted action |
|---|---|---|
| 0 — Unverified upstream row | An upstream association claim exists | Retain in pending review; do not match as confirmed malicious |
| 1 — Historical independent observation | Two or more distinct original publishers observed the same exact IP at different or overlapping times | Retrospective hunting only; verify source independence and context |
| 2 — Current corroborated evidence | Current exact indicator observation, source provenance, independently verified groups, maliciousness evidence and framework association separately | Candidate for human review; **not automatically approved** |
| 3 — Human-approved indicator | Authorized reviewer records rationale, TTL, provider terms, false-positive analysis and independent validation; second-person review completed | Separate protected production release process (not implemented here) |

**At the current as-of date (2026-12-20):** Tier-1 historical hunt candidates
include \`144.172.64.99\` and \`144.172.64.128\`; their references are
expired under the seven-day network policy. Their reuse by multiple
organizations does not independently prove ARTEX execution or ongoing
maliciousness. **Zero Tier-2 or Tier-3 indicators** are approved.

## Analyst release checklist

Do not escalate a candidate beyond **HUNT ONLY** until all items are
evidenced and recorded:

- [ ] Exact normalized indicator and source reference are verified against
  the primary publication or authorized intelligence delivery.
- [ ] Distinguish observed event time, publication time, retrieval time and
  expiry; a report fetched today is not a newly observed IOC.
- [ ] Original observation organizations and explicit cross-citations are
  resolved; copied indicators do not create independent corroboration.
- [ ] Malware/framework attribution and maliciousness are separately
  substantiated. Shared IP infrastructure alone is insufficient for either.
- [ ] Provider licensing, commercial use and redistribution permissions are
  explicitly reviewed. Live API request budget must be authorized **before**
  enabling network collection.
- [ ] Benign hosting, NAT, proxy/VPN, cloud services, reassignment and
  coincidental IP reuse are considered and false-positive risk documented.
- [ ] Indicator TTL and future revocation strategy are recorded. IP-based
  evidence must be recent and expire quickly.
- [ ] Retrospective Sentinel/Defender KQL is executed by an analyst in the
  intended tenant; actual table coverage, data retention, query time range,
  match direction and query cost are documented.
- [ ] Any proposed MITRE ATT&CK mapping is backed by observed technique
  behavior; merely matching an IP is not proof of password spraying or ARTEX.
- [ ] Reviewer and independent approver sign off separately. No CI output,
  reporter name, GitHub author or provider reputation score substitutes for
  analyst approval.
- [ ] Deploying a watchlist, analytics rule, custom detection or blocklist
  requires a **separate protected production change and rollback plan**.

## Generated review pack

\`python -m scripts.agentic_ai.enrichment.artex_pilot --input
data/agentic-ai/pending_review.csv --output /tmp/artex-review
--as-of 2026-12-20T00:00:00+00:00\` creates:

- \`analyst_review_queue.jsonl\` — all ARTEX candidates with source counts,
  review priorities and **false** approval/deployment flags.
- \`sentinel_correlated_historical_ips.kql\` — focused historical IP matching
  against \`CommonSecurityLog\`, lookback 90 days *subject to tenant retention*.
- \`defender_correlated_historical_ips.kql\` — focused hunting against
  \`DeviceNetworkEvents\`, lookback 30 days; the October 2026 observations
  may be outside Defender retention. **No hits does not disprove activity.**
- \`historical_hunt_metadata.json\` — purpose, table dependencies, limitations,
  unapproved status, and explicit prohibition on automated deployment.
- \`manifest.jsonl\`, \`original_source_audit.jsonl\` and previously generated
  broad unverified hunts for analysts choosing an exploratory scope.

These queries have **not been executed against a Microsoft Sentinel or
Defender tenant**; only generation/fixture assertions are CI-tested.
Reference fields for actual schema validation:

- [Microsoft Sentinel CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)
- [Defender XDR DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

## Production boundary

As long as automatic GitHub scheduling remains unreliable, the IOC
collection workflow is runnable manually. The temporary five-minute
scheduler diagnostic should be removed or disabled after diagnosing the
issue to avoid excessive no-op executions if GitHub scheduling resumes.

**This PR is a development proposal.** Treat generated artifact names,
source counts, CI-green checks and provisional signal points as
information for review, not trusted production detection decisions.
