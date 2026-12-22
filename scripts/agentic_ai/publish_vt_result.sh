#!/usr/bin/env bash
set -euo pipefail
# This branch contains only the machine-readable cross-reference report.
branch=automation/vt-crossref-results
path=virustotal_cross_reference_results.json
report="${1:?report path required}"
expected="${2:?trusted digest required}"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
actual="$(sha256sum "$report" | cut -d' ' -f1)"
test "$actual" = "$expected"
# Reject dangerous or incompatible result content before creating Git objects.
python - "$report" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    result = json.load(f)
if (result.get("schema_version") != 1 or result.get("provider") != "virustotal" or result.get("promoted") != 0
        or result.get("no_match_means_safe") is not False
        or any(row.get("approved_for_blocking") is not False for row in result["records"].values())):
    raise SystemExit("unexpected review result schema or promotion flags")
PY
remote=$(git ls-remote --heads origin "refs/heads/$branch")
previous=$(printf '%s' "$remote" | cut -f1)
parents=()
if [ -n "$previous" ]; then
  git fetch --no-tags origin "refs/heads/$branch"
  test "$(git rev-parse FETCH_HEAD)" = "$previous"
  test "$(git ls-tree --name-only "$previous")" = "$path"
  test "$(git show -s --format=%ae "$previous")" = '41898282+github-actions[bot]@users.noreply.github.com'
  test "$(git show -s --format=%s "$previous")" = 'chore: refresh VirusTotal results'
  parents=(-p "$previous")
fi
blob=$(git hash-object -w "$report")
tree=$(printf '100644 blob %s\t%s\n' "$blob" "$path" | git mktree)
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com'   commit-tree "$tree" "${parents[@]}" -m 'chore: refresh VirusTotal results' > "${report}.commit"
commit=$(cat "${report}.commit")
# No force-push and no branch other than the dedicated report branch.
git push origin "$commit:refs/heads/$branch"
