#!/usr/bin/env bash
set -euo pipefail
umask 077
personal=()
if [[ "${CTH_PERSONAL_VT:-false}" == "true" ]]; then personal+=(--personal-vt); fi
cd /opt/cth-app
exec /usr/bin/python3 -m scripts.agentic_ai.taxii_server serve  --database /var/lib/cth/state.sqlite3 --port 8443  --cert /etc/cth/origin.crt --key /etc/cth/origin.key "${personal[@]}"
