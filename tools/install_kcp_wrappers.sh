#!/usr/bin/env bash
# Sync tracked KCP retrieval-wrapper sources to their active local-bin commands.
# Default mode is --check and performs no mutation.
#
# Covered commands (tracked source -> installed command):
#   tools/agent_retrieval_authority.py -> agent-retrieval-authority   (python, CANONICAL_SOURCE_TRACKED marker required)
#   tools/agent_graph_query.sh         -> agent-graph-query           (bash shim)
#   tools/agent_query_gate_doctor.sh   -> agent-query-gate-doctor     (bash shim)
#
# Modes:
#   --check                 (default) compare tracked source vs installed; no mutation; exit 3 if ANY mismatch.
#   --sandbox-root DIR      install all three into DIR and verify hashes; never touches ~/.local/bin.
#   --install --yes         live install; per-command unique backup before overwrite; skips already-matching.
#
# Exit codes: 0 ok/all-match, 3 mismatch (check), 64 bad args/unsafe target/missing --yes,
#             65 marker missing, 66 source/target safety failure, 70 post-install hash mismatch.
set -euo pipefail

mode="--check"
yes="no"
sandbox_root=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check) mode="--check" ;;
    --install) mode="--install" ;;
    --sandbox-root)
      if [ "$#" -lt 2 ]; then echo "missing --sandbox-root DIR" >&2; exit 64; fi
      mode="--sandbox-root"
      shift
      sandbox_root="$1"
      ;;
    --yes) yes="yes" ;;
    *) echo "unknown argument: $1" >&2; exit 64 ;;
  esac
  shift
done

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
live_bin="/home/jeremy/.local/bin"
live_bin_real="$(realpath -m -- "$live_bin")"
tmp_paths=()

cleanup() {
  if [ "${#tmp_paths[@]}" -gt 0 ]; then
    rm -f -- "${tmp_paths[@]}"
  fi
}
trap cleanup EXIT

sha256() {
  sha256sum -- "$1" | cut -d ' ' -f 1
}

reject_unsafe_existing_target() {
  target_path="$1"
  if [ -L "$target_path" ]; then
    echo "refusing symlink target: $target_path" >&2
    exit 66
  fi
  if [ -e "$target_path" ] && [ ! -f "$target_path" ]; then
    echo "refusing non-regular target: $target_path" >&2
    exit 66
  fi
}

install_file() {
  source_path="$1"
  target_path="$2"
  reject_unsafe_existing_target "$target_path"
  tmp_path="$(mktemp "${target_path}.tmp.XXXXXX")"
  tmp_paths+=("$tmp_path")
  cp -p -- "$source_path" "$tmp_path"
  chmod 755 "$tmp_path"
  mv -fT -- "$tmp_path" "$target_path"
}

# table rows: source_file|target_name|marker_required
entries=(
  "agent_retrieval_authority.py|agent-retrieval-authority|yes"
  "agent_graph_query.sh|agent-graph-query|no"
  "agent_query_gate_doctor.sh|agent-query-gate-doctor|no"
)

target_dir="$live_bin"
if [ "$mode" = "--sandbox-root" ]; then
  if [ -z "$sandbox_root" ]; then echo "missing --sandbox-root DIR" >&2; exit 64; fi
  target_dir="$(realpath -m -- "$sandbox_root")"
  case "$target_dir" in
    "$live_bin_real"|"$live_bin_real"/*)
      echo "refusing --sandbox-root inside live bin: $target_dir" >&2
      exit 64
      ;;
  esac
  mkdir -p -- "$target_dir"
fi

overall=0
for row in "${entries[@]}"; do
  IFS='|' read -r src_file tgt_name marker <<<"$row"
  source_path="$script_dir/$src_file"
  target_path="$target_dir/$tgt_name"

  if [ -L "$source_path" ] || [ ! -f "$source_path" ]; then echo "source missing or unsafe: $source_path" >&2; exit 66; fi
  if [ "$marker" = "yes" ] && ! grep -q 'CANONICAL_SOURCE_TRACKED = True' "$source_path"; then
    echo "CANONICAL_SOURCE_TRACKED marker missing: $source_path" >&2; exit 65
  fi

  source_sha="$(sha256 "$source_path")"
  target_sha="missing"
  if [ -e "$target_path" ]; then
    reject_unsafe_existing_target "$target_path"
    target_sha="$(sha256 "$target_path")"
  fi
  echo "command=$tgt_name source=$source_path source_sha256=$source_sha target=$target_path target_sha256=$target_sha"

  case "$mode" in
    --check)
      if [ "$source_sha" = "$target_sha" ]; then
        echo "status=$tgt_name:match"
      else
        echo "status=$tgt_name:mismatch"
        overall=3
      fi
      ;;
    --sandbox-root)
      install_file "$source_path" "$target_path"
      new_sha="$(sha256 "$target_path")"
      if [ "$new_sha" = "$source_sha" ]; then
        echo "status=$tgt_name:sandbox_installed"
      else
        echo "sandbox hash mismatch: $tgt_name" >&2
        overall=70
      fi
      ;;
    --install)
      if [ "$yes" != "yes" ]; then echo "refusing live install without --yes" >&2; exit 64; fi
      if [ "$source_sha" = "$target_sha" ]; then
        echo "status=$tgt_name:already_match_skip"
        continue
      fi
      backup_path=""
      if [ -f "$target_path" ]; then
        backup_path="$(mktemp "${target_path}.bak.$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
        rm -f -- "$backup_path"
        cp -p -- "$target_path" "$backup_path"
        backup_sha="$(sha256 "$backup_path")"
        if [ "$backup_sha" != "$target_sha" ]; then
          echo "backup hash mismatch before install: $tgt_name" >&2
          exit 70
        fi
        echo "backup=$tgt_name:$backup_path"
      fi
      install_file "$source_path" "$target_path"
      new_sha="$(sha256 "$target_path")"
      if [ "$new_sha" = "$source_sha" ]; then
        echo "status=$tgt_name:installed"
      else
        echo "install hash mismatch: $tgt_name" >&2
        if [ -n "$backup_path" ] && [ -f "$backup_path" ]; then
          cp -p -- "$backup_path" "$target_path"
          chmod 755 "$target_path"
          echo "restore=$tgt_name:$backup_path" >&2
        fi
        exit 70
      fi
      ;;
    *)
      echo "invalid mode: $mode" >&2; exit 64
      ;;
  esac
done

exit "$overall"
