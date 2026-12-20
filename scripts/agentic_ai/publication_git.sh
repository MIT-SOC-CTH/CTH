#!/usr/bin/env bash
set -euo pipefail
branch=automation/agentic-ioc-review
git fetch origin refs/heads/main:refs/remotes/origin/main
test "$(git rev-parse origin/main)" = "$GITHUB_SHA"
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test -z "$(git status --porcelain --untracked-files=no)"
remote=$(git ls-remote --heads origin "$branch")
expected=$(printf '%s' "$remote" | cut -f1)
if [ -n "$expected" ]; then
  git fetch origin "refs/heads/$branch"
  test "$(git rev-parse FETCH_HEAD)" = "$expected"
  # Only replace a single bot-generated commit, never an arbitrary branch.
  test "$(git show -s --format=%ae "$expected")" = '41898282+github-actions[bot]@users.noreply.github.com'
  test "$(git show -s --format=%s "$expected")" = 'chore: refresh upstream IOC review snapshot'
  test "$(git rev-list --parents -n 1 "$expected" | wc -w)" -eq 2
  while IFS= read -r path; do
    case "$path" in
      data/agentic-ai/pending_review.csv|data/agentic-ai/candidate_state.json|data/agentic-ai/agentic_ai_iocs.csv|data/agentic-ai/catalog_status.json) ;;
      *) exit 1 ;;
    esac
  done < <(git diff-tree --no-commit-id --name-only -r "$expected")
fi
cp operational-report/pending_review.csv data/agentic-ai/pending_review.csv
cp operational-report/candidate_state.json data/agentic-ai/candidate_state.json
cp operational-report/agentic_ai_iocs.csv data/agentic-ai/agentic_ai_iocs.csv
cp operational-report/catalog_status.json data/agentic-ai/catalog_status.json
git add -- data/agentic-ai/pending_review.csv data/agentic-ai/candidate_state.json data/agentic-ai/agentic_ai_iocs.csv data/agentic-ai/catalog_status.json
if git diff --cached --quiet; then
  echo unchanged
  exit 0
fi
tree=$(git write-tree)
if [ -n "$expected" ] && [ "$(git rev-parse "$expected^{tree}")" = "$tree" ]; then
  echo existing
  exit 0
fi
git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
git commit -qm 'chore: refresh upstream IOC review snapshot'
test "$(git ls-remote origin refs/heads/main | cut -f1)" = "$GITHUB_SHA"
git push --force-with-lease="refs/heads/$branch:$expected" origin "HEAD:refs/heads/$branch" >&2
echo published
