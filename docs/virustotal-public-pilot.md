# VirusTotal public API pilot
Optional, personal non-commercial pilot. The [public API limits](https://docs.virustotal.com/reference/public-vs-premium-api)
are 4 requests/minute and 500/day, subject to daily/monthly account quota.
Check [your key and quota](https://www.virustotal.com/gui/my-apikey).
Do not run this API for corporate/customer workflows or submit private data.
Do not automate all 500 candidates every six hours.

The adapter makes one exact GET metadata lookup per invocation, stops
on throttling, never uploads or downloads samples, never explicitly requests
rescans and never connects to the indicator itself. VirusTotal warns that
[ip](https://docs.virustotal.com/reference/ip-info) and
[domain](https://docs.virustotal.com/reference/domain-info) queries may be
scanned and added to its community dataset: GET is not a privacy guarantee.
Only select a previously publicly documented, explicitly cleared IOC;
no customer-only indicators, unpublished intelligence or PII.
Supported types: SHA-256, MD5, public IPv4/IPv6 and domain; start with a hash.
Generic URLs are deliberately unsupported at this stage.

From a clean checkout of the development branch, load your personal key
into `VT_API_KEY` directly from a secret manager. Set `CTH_VT_KIND`
(e.g. `sha256`), `CTH_VT_PUBLIC_IOC` (one eligible public IOC in the
verified catalog) and both `CTH_VT_PUBLIC_CONFIRMED=true` and
`CTH_VT_PERSONAL_CONFIRMED=true` only after confirming provider
disclosure and personal-use terms. Then run:

```sh
python -m scripts.agentic_ai.enrichment.virustotal_review
```

Do not paste the key into chat, source, a URL, or a workflow input.
The redacted `virustotal-review-report/report.json` records exact match,
aggregate malicious/suspicious engine counts and recency without the
key, indicator, engine detail or response payload. Use a new output path
for each invocation. For example, the CLI accepts `--output /tmp/vt-run`.

The report automatically records current positive detections as
`ti_matched` to reflect provider assertions, not a verified verdict.
The internal freshness windows are 7 days for IP/domain and 90 days
for hashes, not VirusTotal's official guarantees. Engine counts are
not independently verified source groups. A no-match or zero malicious
engines does not establish safety. No promotion or blocking occurs.
This pilot is separate from the scheduled keyless production workflow.

## Optional GitHub pilot

The existing **CIRCL controlled live smoke** workflow can dispatch the
`feature/virustotal-public-pilot` branch version. I recommend the local
route for a personal key; repository writers are inside the trust boundary
of repository-level secrets. If the private repository plan supports
[protected Actions environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments),
create an environment named `vt-personal-pilot`, restrict deployment
branches to exactly `feature/virustotal-public-pilot`, and store
`VT_API_KEY` as its environment secret. Verify those restrictions before
adding any secret. If not supported, keep the key local: do not substitute
a repository-wide secret. GitHub stores the selected public IOC as run
metadata. Select the named branch, choose the input type, enter one public
IOC, and confirm both options. The environment key is scoped to that
lookup step. The report artifact expires after seven days.
