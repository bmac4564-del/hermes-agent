#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
authority="$script_dir/agent-retrieval-authority"
graph_query="$script_dir/agent-graph-query"
paths_file="/home/jeremy/.config/agent-env/paths.env"
if [ ! -f "$paths_file" ]; then
  echo "FAIL missing $paths_file" >&2
  exit 1
fi

# shellcheck disable=SC1090
. "$paths_file"

: "${OBSIDIAN_VAULT_PATH:?missing OBSIDIAN_VAULT_PATH}"
: "${GRAPHIFY_GRAPH_JSON:?missing GRAPHIFY_GRAPH_JSON}"
: "${GRAPHIFY_ARTIFACT_ROOT:?missing GRAPHIFY_ARTIFACT_ROOT}"
: "${AGENTOPS_DIR:?missing AGENTOPS_DIR}"

fail=0
ok() { printf 'OK %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*" >&2; fail=1; }
tmp_files=()
cleanup() {
  if [ "${#tmp_files[@]}" -gt 0 ]; then
    rm -f "${tmp_files[@]}"
  fi
}
trap cleanup EXIT

case "$GRAPHIFY_GRAPH_JSON" in
  *HermesVault.Artifacts/Graphify/current/graph.json) ok "graph path uses sidecar artifact store" ;;
  *) bad "GRAPHIFY_GRAPH_JSON is not the sidecar current graph: $GRAPHIFY_GRAPH_JSON" ;;
esac

if [ -x "$authority" ]; then
  tmp_graph_proof="$(mktemp)"
  tmp_files+=("$tmp_graph_proof")
  if "$authority" doctor >"$tmp_graph_proof" 2>&1; then
    ok "Graphify retrieval proof passed"
  else
    bad "Graphify retrieval unavailable: GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN"
    sed -n '1,80p' "$tmp_graph_proof" >&2
  fi
else
  bad "canonical agent-retrieval-authority missing"
fi

legacy_packet="$AGENTOPS_DIR/ContextPackets/latest.md"
if [ -e "$legacy_packet" ]; then
  bad "legacy generated context packet remains in Obsidian vault: $legacy_packet"
fi

packet="$GRAPHIFY_ARTIFACT_ROOT/context-packets/latest.md"
case "$packet" in
  "$OBSIDIAN_VAULT_PATH"/*)
    bad "context packet path resolves inside Obsidian vault: $packet"
    ;;
esac
if [ -s "$packet" ]; then
  ok "latest context packet exists: $packet"
  now="$(date +%s)"
  mtime="$(stat -c %Y "$packet")"
  age="$((now - mtime))"
  printf 'packet_age_seconds=%s\n' "$age"
  if [ "$age" -le 86400 ]; then
    ok "context packet is fresh"
  else
    bad "context packet older than 86400 seconds"
  fi
else
  bad "latest context packet missing: $packet"
fi

if [ -x "$graph_query" ]; then
  tmp_graph_query="$(mktemp)"
  tmp_files+=("$tmp_graph_query")
  if "$graph_query" "Hermes Obsidian Graphify knowledge bus" >"$tmp_graph_query" 2>&1; then
    ok "agent-graph-query allowed by retrieval proof"
  elif rg -q "GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN" "$tmp_graph_query"; then
    ok "agent-graph-query refuses stale/unproven Graphify"
  else
    bad "agent-graph-query failed without stale/unproven marker"
    sed -n '1,40p' "$tmp_graph_query" >&2
  fi
else
  bad "canonical agent-graph-query missing"
fi

if command -v rg >/dev/null 2>&1; then
  printf 'fallback_bypass_reason=GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN\n'
  tmp_notes_query="$(mktemp)"
  tmp_files+=("$tmp_notes_query")
  if rg -n -m 1 --glob '*.md' --glob '!AgentOps/ContextPackets/**' --glob '!Graphify/**' "Hermes" "$OBSIDIAN_VAULT_PATH" >"$tmp_notes_query" 2>&1; then
    ok "Obsidian note search fallback works via rg with explicit bypass reason"
  else
    bad "Obsidian note search fallback failed via rg"
    sed -n '1,40p' "$tmp_notes_query" >&2
  fi
else
  bad "rg is unavailable for explicit fallback search"
fi

exit "$fail"
