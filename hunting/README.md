# Behavioral password-spray hunting (candidate, review only)

**Why:** The ARTEX/Storm-0940 historical IPs are expired under the
seven-day network IOC policy. Behavioral hunts can still find similar
authentication patterns **without relying on current reputation of those
IPs**. A matching pattern does not attribute activity to ARTEX, Storm-0940,
or any particular actor.

| Query | Platform and table | Schema / licensing prerequisite |
|---|---|---|
| [Sentinel](sentinel/entra_password_spray_review.kql) | Microsoft Sentinel, \`SigninLogs\` | Entra sign-in export to the workspace; validate that fields are populated |
| [Defender](defender/entra_password_spray_review.kql) | Microsoft Defender XDR, \`EntraIdSignInEvents\` | Entra ID P2 and supported sign-in collection; table replaced \`AADSignInEventsBeta\` on October 19, 2026 |

Both use a **7-day window**, group failures per source IP in one-hour
buckets, require **20+ failures across 8+ distinct users**, and consider
password-related failure codes 50126 (invalid credentials) and 50053
(account locked/blocked, can be policy-related). Values are initial
**investigative thresholds**, not empirically calibrated detections.
Events outside the configured windows or lacking requisite Entra telemetry
will be missed. A zero result is not evidence of safety.

Potential false positives include shared NAT or VPN addresses, password
expiration/lockout workflows, application misconfiguration, and security
assessment traffic. Analysts should review actual failure reasons, tenant
baselines, affected accounts, successful sign-ins, conditional access
outcomes and evidence of malicious automation.

The proposed MITRE ATT&CK mapping is **T1110.003 (Password Spraying)**,
but only if behavior is consistent with real password spraying.
Matching an IP or exceeding a threshold does not establish a verified
technique, campaign attribution or compromise.

Authoritative schema references:
- [Azure Monitor SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Defender EntraIdSignInEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table)
- [MITRE ATT&CK T1110.003](https://attack.mitre.org/techniques/T1110/003/)

**Deployment gate:** Both queries are **HUNT ONLY**: no analytics
deployment, custom detection, blocking, or TI promotion. Regression
tests check field usage and query text only; KQL has **not been compiled
or executed in a live tenant**. Any deployment needs separate review
of table availability, syntax, metrics, risk and response controls.
