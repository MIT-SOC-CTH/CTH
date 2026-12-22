# Keyless public IP feed cross-reference
This manual review uses [SANS ISC/DShield](https://isc.sans.edu/feeds_doc.html)
and [blocklist.de](https://www.blocklist.de/en/export.html). Both publish
keyless IP lists. Match the current main-branch unverified catalog locally
against each list; no candidate is transmitted to a provider. DShield's
top-IP list is a small sample; blocklist.de reports recent attack activity
(and includes listed spam networks). An exact
match in a current feed is automatically marked `ti_matched`, with no
analyst review required to record that provider-reported activity. This
does not certify ongoing maliciousness, attribute ARTEX, validate
independent origins or authorize blocking. Stale or unknown-date listings
are historical/context only. Feed file freshness uses the Last-Modified
header (DShield 24h; blocklist.de 2h); it is not an observation timestamp.
No match does not mean safe.

In [CIRCL controlled live smoke](https://github.com/MIT-SOC-CTH/CTH/actions/workflows/circl-live-smoke.yml),
choose **Run workflow**, branch `feature/agentic-ti-crossref`, provider
`public_feeds`. Leave the SHA-256 and domain inputs empty. No Auth-Key or
public-submission confirmation is needed: the job only downloads public
lists, once per selected source. Run no more than once per hour to respect
DShield's data feed guidance; do not resell its data. No automatic scheduling.
 
A private seven-day run artifact contains source attribution, retrieval
time, feed SHA-256, catalog blob ID and exact matches only. A failed feed
is marked unavailable, not a negative finding. Transport success and feed
freshness are reported separately. The run fails if a feed
cannot be parsed. The approved register, main catalog, and provider
configuration are not written. This pilot covers public IPv4/IPv6, not
domains, URLs or file hashes. CIRCL remains available separately for known
file context.
