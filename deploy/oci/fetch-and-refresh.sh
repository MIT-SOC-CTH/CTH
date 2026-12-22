#!/usr/bin/env bash
# Run as dedicated cth user on a personally authorized OCI VM.
set -euo pipefail
umask 077
repo=/var/lib/cth/mirror.git
database=/var/lib/cth/state.sqlite3
export GIT_TERMINAL_PROMPT=0
export GIT_SSH_COMMAND="ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/var/lib/cth/.ssh/known_hosts -i /var/lib/cth/.ssh/github_readonly"
if [[ "$(git -C "$repo" remote get-url origin)" != "git@github.com:MIT-SOC-CTH/CTH.git" ]]; then
  echo 'Unexpected repository origin; no refresh' >&2
  exit 1
fi
git -C "$repo" fetch --depth=1 --no-tags origin +refs/heads/main:refs/remotes/origin/main
# Reports are independent. If a report fetch fails, the last pinned local
# report may be reused only if it still matches main and has fresh evidence.
failed=0
if ! git -C "$repo" fetch --depth=1 --no-tags origin     '+refs/heads/automation/ti-crossref-results:refs/remotes/origin/automation/ti-crossref-results'; then
  echo 'Keyless report fetch failed; using only eligible cached evidence' >&2
  failed=1
fi
personal=()
if [[ "${CTH_PERSONAL_VT:-false}" == "true" ]]; then
  personal+=(--personal-vt)
  if ! git -C "$repo" fetch --depth=1 --no-tags origin       '+refs/heads/automation/vt-crossref-results:refs/remotes/origin/automation/vt-crossref-results'; then
    echo 'Personal VT report fetch failed; using only eligible cached evidence' >&2
    failed=1
  fi
fi
cd /opt/cth-app
/usr/bin/python3 -m scripts.agentic_ai.taxii_refresh --repo "$repo" --database "$database" "${personal[@]}"
exit "$failed"
