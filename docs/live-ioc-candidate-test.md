# One-candidate CIRCL live test

Scope: one previously published SHA-256 already in the branch's
`data/agentic-ai/pending_review.csv`. Only use a hash you independently
confirmed appears in public research and are authorized to send to CIRCL.
The repository's pending status alone does not establish that permission.
Do not use customer-only indicators, private telemetry or newly observed hashes.
GitHub keeps the workflow input as run data. The request sends only that hash
to [CIRCL Hashlookup](https://www.circl.lu/services/hashlookup/), an external service.

Use **Actions → CIRCL controlled live smoke → Run workflow** and select
`feature/agentic-ti-crossref`. Choose `circl`, fill in the SHA-256, and confirm public submission.
The candidate job runs only on that branch, on manual dispatch, and with the
confirmation checked. The older fixed-vector smoke job remains disabled.

If the GitHub form does not display the branch inputs, run from an authenticated
GitHub CLI session after verifying the public source and authorization:

```sh
gh workflow run circl-live-smoke.yml --repo MIT-SOC-CTH/CTH \
  --ref feature/agentic-ti-crossref \
  -f provider=circl \
  -f candidate_sha256='<authorized public SHA-256>' \
  -f confirm_public_submission=true
```

The report records a provider status, not a verdict. `known_file` means an
exact known-file match. `not_found` is also a completed lookup, not proof of
maliciousness or safety. Throttling, authentication failures and invalid
responses fail the test without retrying; do not repeatedly dispatch it to
bypass throttling. The runner does not contact the indicator itself, persist
provider payloads, change a confidence score, verify source independence, or
write to the catalog, approved registry, or any detection platform. The
redacted JSON run artifact expires after seven days. No provider is enabled
in committed config, and no automated schedule calls this workflow.
