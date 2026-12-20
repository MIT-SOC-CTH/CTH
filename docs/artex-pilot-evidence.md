# ARTEX pilot evidence review

Reviewed 2026-12-20. Historical source checks only; no current reputation verdict.

- Datadog, 2026-11-09: https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/ — Appendix / Indicators; 10 IPs and 10 user agents previously matched to the upstream-derived candidate dataset. Same original source as upstream, not independent corroboration.
- Wiz, 2026-10-22: https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors — Indicators of Compromise; three IP entries explicitly reference Microsoft attribution. Generic user agents are noisy.
- Microsoft, 2026-10-21: https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/ — Password Spraying; explicitly documents historical activity from 144.172.64.99. Wiz's citation of Microsoft is not a second independent observation by itself.

IP observations are historical and must not receive a fresh validity period merely because the report was retrieved again. No promotion, live lookup or redistribution of report text authorized.

## Machine-readable pilot and conservative source-independence accounting

The curated \`data/agentic-ai/artex_report_claims.json\` contains exact, human-reviewable
source references only (no report text, no direct requests to indicator addresses).
It tracks original reports, secondary citations, source group, source role, dated
observations and publisher date separately. Original reporting is not a blanket
maliciousness verdict.

- Okta Threat Intelligence, published 2026-11-06:
  https://www.okta.com/en-se/blog/threat-intelligence/agentic-attack-tools-used-to-accelerate-reconnaissance-of-identi/
  Section "The Storm-0940 connection" describes **Okta's own observed activity**
  with \`144.172.64.60\`, \`144.172.64.99\`, and \`144.172.64.128\` during
  October 9–23, 2026. It independently corroborates **historical use of the
  infrastructure**; Okta explicitly does **not** claim that every observed
  attack was ARTEX. The Wiz re-publication of Microsoft's attributions
  is marked \`secondary_citation_of_microsoft\` and does not add an origin group.
- Microsoft's direct documented Oct 10–14 password-spray telemetry from
  \`144.172.64.99\` and Okta's observation are two distinct original historical
  reporting organizations for that IP. This remains an unapproved historical
  assessment; it does **not** satisfy current freshness, current maliciousness,
  framework certainty, or the analyst-approval gate.

Run on the pinned review snapshot (no network or credentials):
\`\`\`bash
python -m scripts.agentic_ai.enrichment.artex_pilot \
  --input data/agentic-ai/pending_review.csv \
  --output /tmp/artex-historical-review \
  --as-of 2026-12-20T00:00:00+00:00
\`\`\`
The output contains \`manifest.jsonl\`, \`vendor_evidence.jsonl\`,
\`rdap_context.jsonl\` (empty unless offline fixtures supplied),
\`sentinel_review.csv\`, \`sentinel_historical_ip.kql\`,
\`defender_historical_ip.kql\` and \`report.json\`. The PR-only
\`artex-pilot-review.yml\` workflow tests and uploads these as a seven-day artifact.

**Freshness:** All network candidates use the source *reported date* as a
clearly marked proxy, **not** a verified last-seen time. Primary-source
observations use documented observation end dates where available; otherwise
publication date is explicitly marked as a proxy. Network artifacts older
than seven days remain retrospective-hunt candidates, not active validated IOCs.
The pilot never calls a reputation service; all CIRCL live smoke allowance
has been consumed and all extra live providers remain disabled pending
licensing, budget approval and evidence validation.

**RDAP:** An optional \`--rdap-fixtures\` file accepts one JSON object per line:
\`{"indicator_type":"ipv4","indicator":"144.172.64.99","framework":"artex","response":{"objectClassName":"ip network","startAddress":"144.172.64.0","endAddress":"144.172.64.255"}}\`.
The response is treated only as *unverified registration context*, not a
reputation verdict or ARTEX attribution. Do not assume ownership or registrant
records indicate maliciousness.

All generated KQL and the CSV are marked **HUNT ONLY** and must not be used
for blocking, automatic analytics promotion, or an approved IOC watchlist.
