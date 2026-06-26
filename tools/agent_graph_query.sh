#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
authority="$script_dir/agent-retrieval-authority"

if [ ! -x "$authority" ]; then
  echo "GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN" >&2
  echo "reason=missing canonical agent-retrieval-authority" >&2
  exit 1
fi

exec "$authority" query "$@"
