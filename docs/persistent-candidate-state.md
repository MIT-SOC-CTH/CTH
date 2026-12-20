# Persistent candidate state

The operational workflow generates candidate_state.json from the prepared CSV and accepted main baseline. Git publication stages both files in one commit. State retains source evidence and absent associations; stable association IDs remain compatible with the intelligence foundation. Indicator IDs exclude framework. All evidence is pending. Analyst decisions are stored separately and never written by sync; applying decisions is deferred to MVP 3.

Replay with the same observation timestamp is idempotent. Later observations intentionally update last_seen and manifest, even without material changes. State is retained only after the review PR is accepted; unmerged observations are not durable history. Initial population is generated in a read-only artifact until separately committed. The existing source decline guard applies. The master and enrichment configuration remain protected. Production publication is untested.
