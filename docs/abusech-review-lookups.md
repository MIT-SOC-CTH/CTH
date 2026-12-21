# ThreatFox and MalwareBazaar review lookups

These opt-in adapters add another source of context alongside CIRCL. They
are **not enabled in GitHub Actions or in committed provider configuration**.
No keys are stored in GitHub or in the repository by this change.

| Service | First pilot | Meaning of a match |
| --- | --- | --- |
| [ThreatFox API](https://threatfox.abuse.ch/api/) | One exact domain using `search_ioc` | The provider lists that exact domain; related URLs, subdomains and IP:port pairs are not counted. |
| [MalwareBazaar API](https://bazaar.abuse.ch/api/) | One exact SHA-256 via metadata-only `get_info` | The provider has a record for that exact hash. The adapter never downloads or uploads files. |

First confirm the intended use is covered by your organization's access
terms. Both community endpoints require an Auth-Key; commercial or MSSP
use may require an appropriate subscription. If your entitlement uses the
enhanced commercial API, verify the contracted endpoint and authentication
with abuse.ch before testing; these adapters implement the documented
community contracts only and do not switch endpoints. URLhaus was not
enabled; its exact-query documentation requires authenticated access.

From a clean checkout of `feature/agentic-ti-crossref` on a trusted workstation:

1. Choose one **publicly documented** pending-review indicator and confirm you
   are allowed to send it to that named provider. Never send customer-only data.
2. Load the authorized Auth-Key into `ABUSECH_AUTH_KEY` from your secret
   manager. Do not paste it into chat, shell history, source, or workflow inputs.
3. Set `CTH_TI_PROVIDER` to `threatfox` or `malwarebazaar`, and
   `CTH_PUBLIC_IOC` to the one cleared domain or hash. Set
   `CTH_PUBLIC_IOC_CONFIRMED=true` and `CTH_ABUSECH_ENTITLEMENT_CONFIRMED=true`
   only after completing steps 1 and 2. Then run:
   
   ```sh
   python -m scripts.agentic_ai.enrichment.live_abusech
   ```

Keep the generated `abusech-review-report/report.json` out of Git. The
output is redacted: no Auth-Key, queried value, provider payload or sample.
A clean output directory is required for each test. The adapter makes at
most one request, never retries, and does not follow redirects or contact
the indicator. Do not repeat an invocation to bypass provider throttling.

**How to cross-reference:** For an authorized public hash, compare
MalwareBazaar's metadata result with CIRCL's separate known-file result for
the same hash. A match is provider evidence for analyst review, not an
independent verdict. ThreatFox and MalwareBazaar share the abuse.ch source
family and are not two independently verified sources. No-hit or service
error is not evidence that an IOC is safe. ThreatFox also expires older
indicators from its API ([ThreatFox FAQ](https://threatfox.abuse.ch/faq/)).
No scoring, attribution, approval, publishing, blocking or deployment occurs.
