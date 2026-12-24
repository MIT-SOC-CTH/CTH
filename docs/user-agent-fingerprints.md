# User-Agent detection fingerprints

The generated main candidate list `data/agentic-ai/agentic_ai_iocs.csv`
includes public IP, domain, URL and hash candidates **and** User-Agent
records. User-Agent rows are labeled `indicator_type=user_agent`,
`classification=http_fingerprint`, `match_type=review_required`,
`status=pending_review` and `recommended_action=review_only`.
They are not verified malicious indicators.

The scheduled preparation derives the complete catalog from the approved
public upstream snapshot, seals the combined file and prepares a
deduplicated, case-preserving watchlist alongside the existing Sentinel
review CSVs. The initial snapshot has 500 conventional records and 184 exported User-Agent
fingerprints. One of the 185 source fingerprints begins with a spreadsheet
formula prefix; it is retained in the source snapshot rather than exported
with altered text. The generated catalog is published by the existing upstream
review PR process. Do not edit it manually. Manual IOC data and the
approved registry are not used.

## Sentinel watchlist

Download the `sentinel-unverified-review-candidates` artifact from a
successful review run and use `sentinel_review_user_agents.csv`.
The `UserAgent` column is the watchlist search key; give the alias
`CTH_UserAgents`. Source evidence fields and reported dates are reference
metadata, not proof of maliciousness or last-seen dates.
Import/update only in an authorized environment.

Example hunt for CEF devices that populate RequestClientApplication:

```kusto
let UA = _GetWatchlist('CTH_UserAgents')
    | project UserAgent = tostring(SearchKey), Framework, ReportedDate;
CommonSecurityLog
| where TimeGenerated >= ago(24h)
| where isnotempty(RequestClientApplication)
| extend UserAgent = RequestClientApplication
| join kind=inner UA on UserAgent
| project TimeGenerated, SourceIP, DestinationIP, UserAgent, Framework, ReportedDate
```

Use the actual user-agent field for your WAF, proxy or HTTP telemetry.
The join is literal and case-sensitive. Do not turn fingerprints into
wildcards or regular expressions implicitly. Correlate with other signals,
allowlist legitimate tools after review, and measure false positives before
creating detection rules. User-Agent strings are spoofable and cannot
justify automatic blocking by themselves.

## Scope and integrity

- Preserve normalized literal values; skip unsafe or excessive CSV cells
  without altering them. The originating review snapshot retains these
  records. Do not open raw source CSVs as executable spreadsheets.
- The exact IOC type allowlist in the keyless, VirusTotal, conventional
  STIX and TAXII workflows is unchanged. No User-Agent lookups or new API
  quota use. User-Agent data appears only in the combined review catalog
  and fingerprint watchlist, not the automated STIX/TAXII indicator feeds.
- The combined catalog's manifest records total, exact IOC, and User-Agent
  counts. Existing TI reports retain their previous snapshot identity;
  exports fail closed until a report for the new combined catalog arrives.
  Existing VT cached eligible values remain eligible for cache reuse;
  this change does not reset request history or quota.
- The repository is publicly visible. Do not commit restricted data or
  submit raw customer headers to third-party services.

[Microsoft Sentinel watchlist queries](https://learn.microsoft.com/azure/sentinel/watchlists-queries)
| [CEF User-Agent field mapping](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping)
| [VirusTotal lookup scope](https://docs.virustotal.com/reference/api-search)
