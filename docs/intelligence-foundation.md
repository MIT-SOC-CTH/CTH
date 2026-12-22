# Offline intelligence model and migration

This is a development/compatibility layer, not the scheduled public feed cross-reference. No external provider calls, secrets, scoring or promotion.
Run python -m unittest discover -s tests -p 'test_*.py'.
Run python -m scripts.agentic_ai.intelligence_engine --input data/agentic-ai/pending_review.csv --output /tmp/agentic-v2 (new directory).
The migration preserves Phase 1 fields and adds versioned metadata; the master CSV remains untouched.
Evidence is pending by default. Provider status is not an analyst verdict.
SQLite is local and disposable; do not commit cache files. No persistence across runners yet.
Policy thresholds and validity defaults are reserved for later implementation, not enforced scoring rules.
The regression job exercises migration and the local cache using the committed snapshot. The scheduled keyless IP-feed cross-reference operates independently; see the [release guide](review-ioc-watchlist-release.md).
