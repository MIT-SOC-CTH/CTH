# ThreatFox and MalwareBazaar review lookups

These opt-in adapters add another source of context alongside CIRCL. They
run only when manually selected on the review branch or invoked locally.
No provider is enabled in the committed configuration.

| Service | First pilot | Meaning of a match |
| --- | --- | --- |
| [ThreatFox API](https://threatfox.abuse.ch/api/) | One exact domain using `search_ioc` | The provider lists that exact domain; related URLs, subdomains and IP:port pairs are not counted. |
| [MalwareBazaar API](https://bazaar.abuse.ch/api/) | One exact SHA-256 via metadata-only `get_info` | The provider has a record for that exact hash. The adapter never downloads or uploads files. |

## Run a personal-project pilot in GitHub

1. Sign in to the [abuse.ch authentication portal](https://auth.abuse.ch/),
   review the [community API terms](https://abuse.ch/terms-of-use/), and get
   your personal Auth-Key.
2. In [CTH Actions secrets](https://github.com/MIT-SOC-CTH/CTH/settings/secrets/actions),
   add a repository secret named `CTH_ABUSECH_AUTH_KEY`. Never put the key
   in source, workflow inputs, issue comments, shell history, or chat.
3. Open [CIRCL controlled live smoke](https://github.com/MIT-SOC-CTH/CTH/actions/workflows/circl-live-smoke.yml)
   and select **Run workflow** on `feature/agentic-ti-crossref`. Choose
   `threatfox` or `malwarebazaar`. Enter only the appropriate domain or SHA-256
   from the pending snapshot, after verifying it is publicly documented and
   authorized for that provider. GitHub keeps the IOC input as run data.
4. Confirm both public submission and community access, then start the
   workflow. Download the redacted `abusech-live-candidate-report` artifact;
   it expires after seven days. The key is not used by the CIRCL job.

The integration uses the documented community API. URLhaus and enhanced
commercial endpoints are not part of this pilot.

## Run locally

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
