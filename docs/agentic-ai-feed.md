# Agentic AI IOC feed — Phase 1

Run from repository root with Python 3.12:
```sh
python -m unittest discover -s tests -p test_agentic_iocs.py
python -m scripts.agentic_ai.sync_iocs
```
The pending CSV is a full upstream snapshot, not an independently validated feed. Exact duplicate evidence records are removed; distinct evidence is preserved. Changes and removals appear in Git diffs. The SHA-256 identifies the downloaded bytes, not a Git commit. The master CSV is intentionally empty and is never overwritten by synchronization. Analysts must independently verify framework attribution, maliciousness, expiry and matching semantics before promotion. No automatic blocking. User-agent and URI matching semantics require review. Do not open raw untrusted CSV in spreadsheet software without formula-safe import. Do not visit indicator URLs. Scheduled workflow opens or refreshes a review PR; repository settings must permit Actions to create PRs. Scheduled runs begin only after the workflow is merged into the default branch. No secrets needed.

Upstream: https://github.com/ThreatDefence/agentic-attack-detections (MIT). See attribution notice. Independent enrichment, lifecycle history and Sentinel export are future work.
