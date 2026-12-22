# TAXII 2.1 private lab prototype (milestone 2)

This is a **local, read-only** HTTPS service built on the offline STIX
exporter's verified evidence selection. It is not an internet-facing
production server, does not contact TI providers, and does not modify the
scheduled collection workflow, catalog, approved registry, or firewalls.
Do not use it to block traffic. The separate personal VirusTotal collection
is explicitly opt-in for both import and serving, not eligible for commercial
SOC use under the public API terms.

## 1. Import a verified report

Download the relevant private report branch JSON using authorized GitHub
access. Use the matching prepared snapshot (or current main if the reported
catalog blob matches). Keep all generated state outside the repository.

```bash
umask 077
mkdir -p "$HOME/cth-taxii-lab"
python -m scripts.agentic_ai.taxii_server ingest \
  --database "$HOME/cth-taxii-lab/state.sqlite3" \
  --catalog-dir data/agentic-ai \
  --keyless-report /path/to/cross_reference_results.json
```

For the personal VirusTotal adapter only, optionally add
`--vt-report /path/to/virustotal_cross_reference_results.json --personal-vt`.
It will be rejected without the flag. One or both reports may be submitted
in a single transaction; omitting a provider's report leaves that collection
untouched. Mismatched catalog blobs, conflicting/out-of-order report versions,
and inconsistent current evidence are rejected. Reports are checked against
the verified catalog and each provider's expiry at **import time**.

The SQLite store persists object IDs, versions and insertion times across
runs. Reimporting identical current evidence is idempotent. Continued positive
evidence preserves the Indicator's ID and original creation/valid-from
timestamps; a changed expiration or source evidence becomes a new version.
Disappearing or expired indicators are explicitly revoked on the next
successful import for that collection. Reappearance after revocation receives
a new ID. All historical versions are retained up to a 50,000-version lab cap;
no silent truncation or purge. When no report is supplied, the last object
still carries its original valid_until value; **consumers must honor expiry and
revocation**. There is no automatic background ingestion in this prototype.

## 2. Generate a local TLS certificate and launch

For local testing only, create and trust a dedicated short-lived certificate.
Never commit the key, credentials, SQLite file, or exported indicators.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$HOME/cth-taxii-lab/key.pem" \
  -out "$HOME/cth-taxii-lab/cert.pem"
chmod 600 "$HOME/cth-taxii-lab/key.pem"

export CTH_TAXII_USER=cth-lab
# Bash: enter a new strong local password (at least 16 ASCII characters).
read -r -s -p 'TAXII password: ' CTH_TAXII_PASSWORD; echo
export CTH_TAXII_PASSWORD
python -m scripts.agentic_ai.taxii_server serve \
  --database "$HOME/cth-taxii-lab/state.sqlite3" \
  --cert "$HOME/cth-taxii-lab/cert.pem" \
  --key "$HOME/cth-taxii-lab/key.pem" --port 8443
```

TLS 1.2 or newer is mandatory in the CLI, with Basic Auth. The service binds
only to 127.0.0.1. Missing/short credentials prevent startup. Add
`--personal-vt` to serve the separate personal collection **only** in a personal
lab. The same local credential can read enabled collections; there is no
multi-tenant authorization or public hosting here.

| Resource | Local URL or ID |
| --- | --- |
| Discovery | `https://127.0.0.1:8443/taxii2/` |
| API root | `https://127.0.0.1:8443/cth/` |
| Keyless detection collection | `9eebdaf6-4832-4ee0-a260-4b794070a978` |
| Optional personal VT collection | `6a1a36ce-042d-4fb2-99d5-4fb7e4b25513` |

Example query with certificate verification (curl prompts for the password):

```bash
curl --cacert "$HOME/cth-taxii-lab/cert.pem" \
  --user "$CTH_TAXII_USER" \
  -H 'Accept: application/taxii+json;version=2.1' \
  https://127.0.0.1:8443/cth/collections/
```

Implements read endpoints for discovery, API root, collection list and item,
objects, manifests, individual object and version retrieval. Implements
`added_after`, `limit`, identifier/type/spec-version/version filtering,
ascending insertion-date order, bounded pages and signed continuation tokens.
The token binds the query and stable read snapshot, so concurrent ingestion
does not skip data within a page sequence. Tokens expire on server restart;
clients can start a new poll using the last insertion timestamp. Empty results
return an empty envelope, without first/last dates as there are no objects.
Remote POST/PUT/DELETE/PATCH requests are forbidden. Unverified candidate SCOs
are deliberately not served as malicious Indicators.

## Test

```bash
python -m unittest discover -s tests -p 'test_taxii_lab.py'
# Optional independent TAXII client and certificate-verified HTTPS test.
python -m venv /tmp/cth-taxii-test
/tmp/cth-taxii-test/bin/pip install taxii2-client==2.3.0
/tmp/cth-taxii-test/bin/python -m unittest discover -s tests -p 'test_taxii_lab.py'
```

The optional test generates a temporary trusted certificate and uses
`taxii2client.v21` to discover endpoints, read both collections, paginate
objects and manifests, and retrieve a specific object. It does not use
external TI services or a customer environment. The standard test suite
also verifies authentication failures, denial of writes, opt-in isolation,
invalid cursor/filters, stable IDs, version history, incremental polling,
revocation and report-to-store ingestion. Fixtures are synthetic.

## Before any real SIEM or firewall connection

This is an independently exercised **TAXII 2.1 subset**, not a certification
of full protocol conformance or a Sentinel/FortiSIEM/FortiGate interoperability
claim. A SaaS SIEM cannot reach its own loopback address as a feed. Next,
choose an authorized hosting environment, deploy using a real HTTPS endpoint
and per-client authentication, firewall/rate limits, access and secret
management, refresh cadence and reliable durable storage, backup/retention,
and a dedicated lab workspace for connector verification. Evaluate source
licenses, especially the public VirusTotal API, before distribution; don't
serve personal evidence to a workplace. Design separately authorized
enforcement-only feeds with withdrawal/expiry and a product-specific pilot
before connecting a firewall or IPS. The TAXII 2.0 protocol is not implemented.

References: [TAXII 2.1 standard](https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html),
[STIX 2.1 standard](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html),
[Sentinel TAXII connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-threat-intelligence-taxii).
