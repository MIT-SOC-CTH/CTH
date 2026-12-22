# Optional scheduled VirusTotal cross-reference

Personal, non-commercial use only. This stage is **disabled by default**:
the repo variable `CTH_VT_AUTOMATION_ENABLED` must be explicitly set to
`true`, the `enabled` configuration flag must be explicitly true, and the
exact allowlist in `config/virustotal_public_iocs.json` must be authorized
and nonempty. The initial 499 entries, cleared on December 22, 2026, were
matched against a pinned public upstream snapshot. Future catalog additions
are not automatically allowlisted. The stage only runs on a scheduled
main-branch refresh, never in PR CI or manual production runs. Keep the
existing public-feed integration independent.

Each authorized entry is a type, exact normalized indicator and documented
public source, for example (illustrative, not a real allowlist entry):

```json
{"indicator_type":"sha256","indicator":"<64 lowercase hex characters>","public_source":"https://example.invalid/research"}
```

Supported types: public IPv4/IPv6, SHA-256, MD5, domain and public HTTP(S)
URL without query strings, fragments or credentials. URL IDs follow the
[official base64 form](https://docs.virustotal.com/reference/url). A
returned URL must match the exact candidate; canonicalization differences
are conservatively not treated as matches. VirusTotal warns that API
queries can be added to the community dataset: even GET requests are not
a confidentiality mechanism. Never clear private or customer-only values.
Do not scan, upload, download or rescan samples or URLs.

For scheduled use, configure an Actions environment `vt-scheduled-personal`
with **main-only** branch restriction, a personal `VT_API_KEY` environment
secret, and an explicit authorization to repeatedly query the selected
public indicators. Do not repurpose the personal pilot's restricted
environment secret or broaden its access without approval. Keep production
disabled if the GitHub plan cannot restrict the environment.

The batch verifies the sealed prepared catalog, excludes entries absent
from it, and round-robins IP, hash, domain and URL categories, prioritizing previously unqueried/oldest entries within each. It makes
at most 5 lookups/run with 21 seconds between calls (below the [public
API limit](https://docs.virustotal.com/reference/public-vs-premium-api)
of 4/min and 500/day). It also maintains a 20-attempt UTC daily ledger
and rechecks a candidate no sooner than 24 hours. Throttling, authentication
and invalid responses stop the batch. No retries. Only scheduled events
are allowed. If report publication fails, do not rerun automatically or
use extra accounts to bypass quotas.

The successful job publishes a digest-verified JSON report to
`automation/vt-crossref-results` as `virustotal_cross_reference_results.json`
and a seven-day GitHub artifact. The dedicated report includes only
cleared public candidate values, aggregate engine counts, cache timing
and explicit source status. Provider-reported engine detections are not
independently verified verdicts; prior positive detections expire and do
not count as current beyond the internal freshness limit.
No automatic blocking, approval, or framework attribution occurs.
