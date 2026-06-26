#!/usr/bin/env python3
"""Fail-closed retrieval authority gate for Graphify-derived context."""

# TRACKED SOURCE: tools/agent_retrieval_authority.py in the non-live Hermes control-plane repo.
# INSTALL TARGET: /home/jeremy/.local/bin/agent-retrieval-authority.
# Do not edit the local-bin copy directly; patch this tracked source, test it, then install with operator approval.

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CANONICAL_SOURCE_TRACKED = True
CANONICAL_SOURCE_RELPATH = "tools/agent_retrieval_authority.py"
INSTALL_TARGET = "/home/jeremy/.local/bin/agent-retrieval-authority"


MARKER = "GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN"
AUTHORITY_PROVEN_MARKER = "GRAPH_AUTHORITY_PROVEN"
PATHS_ENV = Path("/home/jeremy/.config/agent-env/paths.env")
CANONICAL_GRAPHIFY_EXECUTABLE = Path("/home/jeremy/.local/bin/graphify")
REQUIRED_PROOF_FILES = ("manifest.json", "freshness.json", "build-report.json")
SCAN_SCHEMA_VERSION = "slice2a-source-manifest-v1"
PROOF_SCHEMA_VERSION = "graphify-proof-v1"
PASS_STATUSES = {"pass", "passed", "fresh", "success"}
PROMOTION_STATUSES = {"promoted", "synthetic_valid", "run_validated_not_promoted"}
CURRENT_AUTHORITY_PROMOTION_STATUSES = {"promoted"}
FORBIDDEN_COMMAND_FRAGMENTS = (
    "graphify hermes install",
    "graphify install --platform hermes",
    "graphify rebuild",
    "graphify promote",
    "graphify update",
    "graphify watch",
    "graphify install",
    "hook install",
    "systemctl",
    "service restart",
    "git commit",
    "git push",
)
PROVIDER_ENV_KEYS = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "MOONSHOT_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
)
BACKEND_ENV_KEYS = PROVIDER_ENV_KEYS + ("OLLAMA_API_KEY",)
SEMANTIC_WARNING_KEYWORDS = (
    "failed",
    "requires",
    "missing",
    "error",
    "warning",
    "invalid json",
    "skipping chunk",
    "hollow response",
    "truncated",
    "truncation",
)
SEMANTIC_FAILURE_MARKERS = (
    "failed",
    "invalid json",
    "skipping chunk",
    "hollow response",
    "truncated",
    "truncation",
)
SECRET_REDACTION_PATTERNS = (
    re.compile(r"(sk-|ghp_|github_pat_|AKIA|xoxb-|xoxp-|AIza)[A-Za-z0-9_/+=.\-]+"),
    re.compile(r"(Authorization:\s*Bearer\s+)[^\s]+", re.IGNORECASE),
    re.compile(r"((?:api[_-]?key|token|secret|password)\s*[=:]\s*)[^\s]+", re.IGNORECASE),
    re.compile(r"https?://[^\s)]+", re.IGNORECASE),
)
COMMAND_POLICY_FLAGS = (
    "no_graphify_hermes_install",
    "no_graphify_install_platform_hermes",
    "no_hook_install",
    "no_vault_output",
    "no_current_overwrite_without_backup",
    "no_service_restart",
    "no_commit_push",
)
INDEXED_EXTENSIONS = {".md"}
GENERATED_DIR_MARKERS = {
    "contextpackets",
    "context-packets",
    "graphify",
    "graphify-out",
    "cache",
    "caches",
    "__pycache__",
}
GENERATED_FILE_PATTERNS = {
    "graph.json",
    "combined-graph.json",
    "graph.html",
    "graph.svg",
    "graph.graphml",
    "graph.canvas",
    "graph-manifest.json",
    "graph-manifest.md",
    "graph_report.md",
    "graph_tree.html",
    ".graphify*",
    "*.cache",
}
DENIED_DIR_MARKERS = {
    ".git",
    ".hg",
    ".svn",
    ".obsidian",
    ".ssh",
    ".gnupg",
    "appdata",
    "browser",
    "browsers",
    "cookies",
    "credentials",
    "logs",
    "node_modules",
    "private-keys",
    "runtime",
    "state",
    "tokens",
    "venv",
    ".venv",
}
DENIED_FILE_PATTERNS = {
    ".env",
    ".env.*",
    "env.*",
    "*token*",
    "*secret*",
    "*credential*",
    "*credentials*",
    "*cookie*",
    "*private*key*",
    "*id_rsa*",
    "*id_dsa*",
    "*id_ecdsa*",
    "*id_ed25519*",
    "*auth*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kubeconfig",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.log",
    "log.md",
}


def load_paths_env() -> dict[str, str]:
    env = dict(os.environ)
    if not PATHS_ENV.exists():
        return env
    if not PATHS_ENV.is_file():
        return env
    for raw_line in PATHS_ENV.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or not line.startswith("export "):
            continue
        key_value = line[len("export ") :]
        if "=" not in key_value:
            continue
        key, value = key_value.split("=", 1)
        env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def resolved(path: str | Path) -> Path:
    return Path(path).expanduser().resolve()


def under(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def read_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scanner_sha256() -> str:
    return sha256_file(Path(__file__).resolve())


def canonical_payload_sha256(payload: dict[str, Any], *, drop_key: str | None = None) -> str:
    normalized = dict(payload)
    if drop_key is not None:
        normalized.pop(drop_key, None)
    encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def utc_run_id(prefix: str) -> str:
    return f"{prefix}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"


def shell_command(command: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)


def command_policy_ok(command: list[str]) -> tuple[bool, list[str]]:
    text = shell_command(command).lower()
    reasons = [fragment for fragment in FORBIDDEN_COMMAND_FRAGMENTS if fragment in text]
    return not reasons, reasons


def pass_status(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() in PASS_STATUSES)


def promotion_status(value: Any) -> bool:
    return isinstance(value, str) and value.lower() in PROMOTION_STATUSES


def nested_get(payload: Any, *paths: str) -> Any:
    for dotted in paths:
        node = payload
        ok = True
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                ok = False
                break
            node = node[part]
        if ok:
            return node
    return None


def graph_counts(path: Path) -> tuple[int | None, int | None]:
    data = read_json(path)
    if not isinstance(data, dict):
        return None, None
    nodes = data.get("nodes")
    links = data.get("links", data.get("edges"))
    return (
        len(nodes) if isinstance(nodes, list) else None,
        len(links) if isinstance(links, list) else None,
    )


def graph_source_path_candidates(path: Path) -> list[str]:
    data = read_json(path)
    candidates: list[str] = []

    def visit(node: Any, key_hint: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                visit(value, str(key).lower())
        elif isinstance(node, list):
            for value in node:
                visit(value, key_hint)
        elif isinstance(node, str):
            hint = key_hint.lower()
            looks_pathish = "/" in node or "\\" in node or node.endswith((".md", ".json", ".log", ".db"))
            source_key = "source" in hint or "path" in hint or hint in {"src", "file", "filename"}
            if source_key and looks_pathish:
                candidates.append(node)

    visit(data)
    return candidates


def parse_time_ns(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return int(text)
        try:
            from datetime import datetime

            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            return int(datetime.fromisoformat(text).timestamp() * 1_000_000_000)
        except ValueError:
            return None
    return None


def path_context(
    *,
    vault: Path | None = None,
    sidecar: Path | None = None,
    graph: Path | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    env = load_paths_env()
    vault = vault or resolved(env["OBSIDIAN_VAULT_PATH"])
    graph = graph or resolved(env["GRAPHIFY_GRAPH_JSON"])
    output_dir = output_dir or resolved(env.get("GRAPHIFY_OUTPUT_DIR", graph.parent))
    sidecar = sidecar or resolved(env.get("GRAPHIFY_ARTIFACT_ROOT", output_dir.parent))
    proof_paths = {name: str(output_dir / name) for name in REQUIRED_PROOF_FILES}
    context_packet_path = sidecar / "context-packets" / "latest.md"
    checks = {
        "sidecar_outside_vault": not under(sidecar, vault),
        "graph_outside_vault": not under(graph, vault),
        "graph_under_sidecar": under(graph, sidecar),
        "proof_paths_outside_vault": all(
            not under(resolved(path), vault) for path in proof_paths.values()
        ),
        "context_packet_path_outside_vault": not under(context_packet_path, vault),
    }
    return {
        "vault_path": str(vault),
        "sidecar_root": str(sidecar),
        "graph_path": str(graph),
        "proof_dir": str(output_dir),
        "proof_paths": proof_paths,
        "context_packet_path": str(context_packet_path),
        "checks": checks,
        "ok": all(checks.values()),
    }


def privacy_class_for_path(path: Path, rel_path: str) -> tuple[str, str]:
    lower_name = path.name.lower()
    lower_rel = rel_path.lower()
    parts = {part.lower() for part in Path(rel_path).parts}

    if any(part in DENIED_DIR_MARKERS for part in parts):
        return "machine_local_or_runtime", "denylisted directory"
    if any(fnmatch.fnmatch(lower_name, pattern) for pattern in DENIED_FILE_PATTERNS):
        return "secret_or_runtime_risk", "denylisted filename pattern"
    if "key" in lower_name or "password" in lower_name:
        return "secret_or_runtime_risk", "denylisted sensitive filename"
    if any(part in GENERATED_DIR_MARKERS for part in parts):
        return "generated_artifact", "generated directory"
    if any(fnmatch.fnmatch(lower_name, pattern) for pattern in GENERATED_FILE_PATTERNS):
        return "generated_artifact", "generated filename pattern"
    if "/graphify/" in f"/{lower_rel}/":
        return "generated_artifact", "Graphify vault artifact"
    if "/agentops/contextpackets/" in f"/{lower_rel}/":
        return "generated_artifact", "generated context packet"
    if path.suffix.lower() in INDEXED_EXTENSIONS:
        return "approved_markdown", ""
    return "unsupported", "unsupported extension"


def classify_record(path: Path, vault: Path) -> dict[str, Any]:
    resolved_path = resolved(path)
    rel_path = resolved_path.relative_to(vault).as_posix()
    stat = path.stat()
    privacy_class, reason = privacy_class_for_path(path, rel_path)
    if privacy_class == "approved_markdown":
        source_class = "indexed"
        skip_reason = ""
        sha = sha256_file(path)
    elif privacy_class == "generated_artifact":
        source_class = "generated"
        skip_reason = reason
        sha = None
    else:
        source_class = "denied" if "risk" in privacy_class or "machine_local" in privacy_class else "generated"
        skip_reason = reason
        sha = None
    return {
        "path": str(path),
        "resolved_path": str(resolved_path),
        "relative_path": rel_path,
        "source_class": source_class,
        "sha256": sha,
        "mtime_ns": stat.st_mtime_ns,
        "mtime": stat.st_mtime,
        "size": stat.st_size,
        "extension": path.suffix.lower(),
        "skip_reason": skip_reason,
        "privacy_classification": privacy_class,
    }


def classify_sample(sample: str, vault: Path) -> dict[str, Any]:
    sample_path = Path(sample)
    path = sample_path if sample_path.is_absolute() else vault / sample_path
    rel_path = path.relative_to(vault).as_posix() if under(resolved(path), vault) else sample
    privacy_class, reason = privacy_class_for_path(path, rel_path)
    if privacy_class == "approved_markdown":
        source_class = "indexed"
    elif privacy_class == "generated_artifact" or privacy_class == "unsupported":
        source_class = "generated"
    else:
        source_class = "denied"
    return {
        "sample": sample,
        "resolved_path": str(resolved(path)),
        "relative_path": rel_path,
        "source_class": source_class,
        "privacy_classification": privacy_class,
        "skip_reason": "" if source_class == "indexed" else reason,
    }


def manifest_hash(vault: Path, indexed_records: list[dict[str, Any]], scanner_hash: str) -> str:
    hash_input = {
        "schema_version": SCAN_SCHEMA_VERSION,
        "scanner_sha256": scanner_hash,
        "vault_path": str(vault),
        "records": [
            {
                "relative_path": record["relative_path"],
                "source_class": record["source_class"],
                "privacy_classification": record["privacy_classification"],
                "sha256": record["sha256"],
                "mtime_ns": record["mtime_ns"],
                "size": record["size"],
                "extension": record["extension"],
            }
            for record in sorted(indexed_records, key=lambda item: item["relative_path"])
        ],
    }
    encoded = json.dumps(hash_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def require_fields(name: str, payload: dict[str, Any], fields: tuple[str, ...], errors: list[str]) -> None:
    for field in fields:
        if field not in payload:
            errors.append(f"{name} missing required field: {field}")


def validate_indexed_records(records: Any, errors: list[str]) -> list[dict[str, Any]]:
    required = (
        "relative_path",
        "source_class",
        "privacy_classification",
        "sha256",
        "mtime_ns",
        "size",
        "extension",
    )
    if not isinstance(records, list):
        errors.append("manifest indexed_records must be a list")
        return []
    normalized: list[dict[str, Any]] = []
    for idx, record in enumerate(records):
        if not isinstance(record, dict):
            errors.append(f"manifest indexed_records[{idx}] must be an object")
            continue
        before_error_count = len(errors)
        require_fields(f"manifest indexed_records[{idx}]", record, required, errors)
        if len(errors) != before_error_count:
            continue
        source_class = record.get("source_class")
        privacy = str(record.get("privacy_classification", ""))
        if source_class != "indexed":
            errors.append(f"manifest indexed_records[{idx}] source_class is not indexed")
        if "generated" in privacy or "risk" in privacy or "machine_local" in privacy:
            errors.append(f"manifest indexed_records[{idx}] privacy classification is not indexable")
        if not record.get("sha256"):
            errors.append(f"manifest indexed_records[{idx}] missing sha256")
        try:
            int(record["mtime_ns"])
            int(record["size"])
        except (TypeError, ValueError):
            errors.append(f"manifest indexed_records[{idx}] mtime_ns/size must be integers")
            continue
        normalized.append(record)
    return normalized


def validate_command_policy(command: str, policy: Any, errors: list[str]) -> None:
    if not isinstance(policy, dict):
        errors.append("build-report command_policy must be an object")
        return
    for flag in COMMAND_POLICY_FLAGS:
        if policy.get(flag) is not True:
            errors.append(f"build-report command_policy flag not true: {flag}")
    lower_command = command.lower()
    for fragment in FORBIDDEN_COMMAND_FRAGMENTS:
        if fragment in lower_command:
            errors.append(f"build-report command_used contains forbidden command fragment: {fragment}")


def validate_graph_source_policy(graph: Path, vault: Path, errors: list[str]) -> None:
    try:
        candidates = graph_source_path_candidates(graph)
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"graph source-path scan failed: {exc}")
        return
    for candidate in candidates:
        raw = candidate.strip()
        if not raw:
            continue
        candidate_path = Path(raw)
        if candidate_path.is_absolute():
            resolved_candidate = resolved(candidate_path)
            if not under(resolved_candidate, vault):
                continue
            rel = resolved_candidate.relative_to(vault).as_posix()
        else:
            rel = raw.replace("\\", "/").lstrip("/")
            resolved_candidate = vault / rel
        privacy, reason = privacy_class_for_path(resolved_candidate, rel)
        if privacy != "approved_markdown":
            errors.append(f"graph references non-indexable source path: {redact_text(raw)} ({reason or privacy})")


def validate_proof_dir(
    proof_dir: Path,
    *,
    vault_override: Path | None = None,
    graph_override: Path | None = None,
    sidecar_override: Path | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    env = load_paths_env()
    proof_dir = resolved(proof_dir)
    default_vault = resolved(vault_override or env["OBSIDIAN_VAULT_PATH"])
    default_graph = resolved(graph_override or env["GRAPHIFY_GRAPH_JSON"])
    default_output = resolved(env.get("GRAPHIFY_OUTPUT_DIR", default_graph.parent))
    default_sidecar = resolved(sidecar_override or env.get("GRAPHIFY_ARTIFACT_ROOT", default_output.parent))
    errors: list[str] = []
    facts: dict[str, Any] = {
        "marker": MARKER,
        "proof_dir": str(proof_dir),
        "vault_path": str(default_vault),
        "graph_path": str(default_graph),
        "sidecar_root": str(default_sidecar),
    }

    if under(proof_dir, default_vault):
        errors.append(f"proof path resolves inside Obsidian vault: {proof_dir}")

    proof_paths = {name: proof_dir / name for name in REQUIRED_PROOF_FILES}
    for name, path in proof_paths.items():
        if not path.exists():
            errors.append(f"missing required proof file: {path}")
        elif path.stat().st_size <= 0:
            errors.append(f"empty required proof file: {path}")
    if errors:
        return False, errors, facts

    try:
        manifest = read_json(proof_paths["manifest.json"])
        freshness = read_json(proof_paths["freshness.json"])
        build_report = read_json(proof_paths["build-report.json"])
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"proof JSON parse failed: {exc}")
        return False, errors, facts

    if not isinstance(manifest, dict) or not isinstance(freshness, dict) or not isinstance(build_report, dict):
        errors.append("proof files must contain JSON objects")
        return False, errors, facts

    manifest_fields = (
        "schema_version",
        "vault_path",
        "sidecar_root",
        "graph_path",
        "scanner_sha256",
        "input_manifest_hash",
        "generated_at",
        "indexed_count",
        "generated_count",
        "denied_count",
        "indexed_records",
        "denied_summary",
        "generated_summary",
        "path_policy",
        "manifest_sha256",
    )
    freshness_fields = (
        "schema_version",
        "status",
        "generated_at",
        "vault_path",
        "graph_path",
        "input_manifest_hash",
        "scanner_sha256",
        "graph_sha256",
        "graph_size_bytes",
        "newest_indexed_mtime_ns",
        "graph_built_at",
        "fresh_after_all_indexed_sources",
        "denied_files_excluded",
        "generated_files_excluded",
        "sidecar_only",
        "result",
    )
    build_fields = (
        "schema_version",
        "status",
        "generated_at",
        "graphify_version",
        "graphify_executable",
        "command_used",
        "command_policy",
        "input_manifest_hash",
        "scanner_sha256",
        "vault_path",
        "sidecar_root",
        "run_dir",
        "stdout_log",
        "stderr_log",
        "graph_output_path",
        "graph_sha256",
        "graph_size_bytes",
        "promotion_status",
        "privacy_gate_status",
        "freshness_gate_status",
    )
    require_fields("manifest", manifest, manifest_fields, errors)
    require_fields("freshness", freshness, freshness_fields, errors)
    require_fields("build-report", build_report, build_fields, errors)
    if errors:
        return False, errors, facts

    if manifest.get("schema_version") != PROOF_SCHEMA_VERSION:
        errors.append("manifest schema_version is unsupported")
    if freshness.get("schema_version") != PROOF_SCHEMA_VERSION:
        errors.append("freshness schema_version is unsupported")
    if build_report.get("schema_version") != PROOF_SCHEMA_VERSION:
        errors.append("build-report schema_version is unsupported")

    vault = resolved(str(manifest["vault_path"]))
    sidecar = resolved(str(manifest["sidecar_root"]))
    graph = resolved(str(manifest["graph_path"]))
    facts.update({"vault_path": str(vault), "sidecar_root": str(sidecar), "graph_path": str(graph)})

    if str(freshness["vault_path"]) != str(manifest["vault_path"]):
        errors.append("freshness vault_path does not match manifest")
    if str(build_report["vault_path"]) != str(manifest["vault_path"]):
        errors.append("build-report vault_path does not match manifest")
    if str(build_report["sidecar_root"]) != str(manifest["sidecar_root"]):
        errors.append("build-report sidecar_root does not match manifest")
    if resolved(str(freshness["graph_path"])) != graph:
        errors.append("freshness graph_path does not match manifest")
    if resolved(str(build_report["graph_output_path"])) != graph:
        errors.append("build-report graph_output_path does not match manifest")

    if under(sidecar, vault):
        errors.append(f"sidecar root resolves inside Obsidian vault: {sidecar}")
    if under(graph, vault):
        errors.append(f"graph path resolves inside Obsidian vault: {graph}")
    if not under(graph, sidecar):
        errors.append(f"graph path not under sidecar root: {graph}")
    if under(proof_dir, vault):
        errors.append(f"proof path resolves inside Obsidian vault: {proof_dir}")
    if not under(proof_dir, sidecar):
        errors.append(f"proof path not under sidecar root: {proof_dir}")

    env_current_graph = resolved(env["GRAPHIFY_GRAPH_JSON"])
    env_current_proof = resolved(env.get("GRAPHIFY_OUTPUT_DIR", env_current_graph.parent))
    if graph == env_current_graph and proof_dir != env_current_proof:
        errors.append("non-current proof attempts to bless current graph")

    path_policy = manifest.get("path_policy")
    if not isinstance(path_policy, dict):
        errors.append("manifest path_policy must be an object")
    else:
        for flag in ("sidecar_outside_vault", "graph_under_sidecar", "graph_outside_vault", "proof_paths_outside_vault"):
            if path_policy.get(flag) is not True:
                errors.append(f"manifest path_policy flag not true: {flag}")

    indexed_records = validate_indexed_records(manifest.get("indexed_records"), errors)
    if manifest.get("indexed_count") != len(indexed_records):
        errors.append("manifest indexed_count does not match indexed_records length")
    if not isinstance(manifest.get("generated_count"), int):
        errors.append("manifest generated_count must be an integer")
    if not isinstance(manifest.get("denied_count"), int):
        errors.append("manifest denied_count must be an integer")

    expected_manifest_sha = canonical_payload_sha256(manifest, drop_key="manifest_sha256")
    if manifest.get("manifest_sha256") != expected_manifest_sha:
        errors.append("manifest manifest_sha256 does not match deterministic self-hash")

    scanner_hash = str(manifest["scanner_sha256"])
    expected_input_hash = manifest_hash(vault, indexed_records, scanner_hash)
    if manifest.get("input_manifest_hash") != expected_input_hash:
        errors.append("manifest input_manifest_hash does not match indexed records")
    if freshness.get("input_manifest_hash") != manifest.get("input_manifest_hash"):
        errors.append("freshness input_manifest_hash does not match manifest")
    if build_report.get("input_manifest_hash") != manifest.get("input_manifest_hash"):
        errors.append("build-report input_manifest_hash does not match manifest")
    if freshness.get("scanner_sha256") != scanner_hash:
        errors.append("freshness scanner_sha256 does not match manifest")
    if build_report.get("scanner_sha256") != scanner_hash:
        errors.append("build-report scanner_sha256 does not match manifest")

    if vault.exists():
        ok_scan, scan_payload = scan_vault(vault, sidecar, graph, proof_dir)
        if not ok_scan:
            errors.extend(scan_payload.get("hard_stops", ["current source scan failed"]))
        elif scan_payload.get("input_manifest_hash") != manifest.get("input_manifest_hash"):
            errors.append("manifest input_manifest_hash does not match current source scan")

    if not graph.exists():
        errors.append(f"graph missing: {graph}")
    else:
        actual_graph_sha = sha256_file(graph)
        actual_graph_size = graph.stat().st_size
        facts.update({"graph_sha256": actual_graph_sha, "graph_size_bytes": actual_graph_size})
        if freshness.get("graph_sha256") != actual_graph_sha:
            errors.append("freshness graph_sha256 does not match actual graph")
        if build_report.get("graph_sha256") != actual_graph_sha:
            errors.append("build-report graph_sha256 does not match actual graph")
        if freshness.get("graph_size_bytes") != actual_graph_size:
            errors.append("freshness graph_size_bytes does not match actual graph")
        if build_report.get("graph_size_bytes") != actual_graph_size:
            errors.append("build-report graph_size_bytes does not match actual graph")
        newest_indexed = max((int(record["mtime_ns"]) for record in indexed_records), default=0)
        graph_built_at_ns = parse_time_ns(freshness.get("graph_built_at"))
        if freshness.get("newest_indexed_mtime_ns") != newest_indexed:
            errors.append("freshness newest_indexed_mtime_ns does not match manifest records")
        if graph_built_at_ns is None or graph_built_at_ns <= newest_indexed:
            errors.append("freshness graph_built_at is not newer than newest indexed source")
        if graph.stat().st_mtime_ns <= newest_indexed:
            errors.append("actual graph mtime is not newer than newest indexed source")

    if not pass_status(freshness.get("status")):
        errors.append("freshness status is not pass/fresh")
    if not pass_status(freshness.get("result")):
        errors.append("freshness result is not pass/fresh")
    for flag in (
        "fresh_after_all_indexed_sources",
        "denied_files_excluded",
        "generated_files_excluded",
        "sidecar_only",
    ):
        if freshness.get(flag) is not True:
            errors.append(f"freshness flag not true: {flag}")

    if not pass_status(build_report.get("status")):
        errors.append("build-report status is not pass/success")
    if not promotion_status(build_report.get("promotion_status")):
        errors.append("build-report promotion_status is not pass/synthetic_valid/promoted")
    if not pass_status(build_report.get("privacy_gate_status")):
        errors.append("build-report privacy_gate_status is not pass")
    if not pass_status(build_report.get("freshness_gate_status")):
        errors.append("build-report freshness_gate_status is not pass")
    validate_command_policy(str(build_report.get("command_used", "")), build_report.get("command_policy"), errors)
    for path_field in ("run_dir", "stdout_log", "stderr_log"):
        path = resolved(str(build_report[path_field]))
        if under(path, vault):
            errors.append(f"build-report {path_field} resolves inside Obsidian vault")
        if not under(path, sidecar):
            errors.append(f"build-report {path_field} is not under sidecar root")

    if graph.exists():
        validate_graph_source_policy(graph, vault, errors)

    provenance_path = proof_dir / "provenance.json"
    provenance: dict[str, Any] | None = None
    if provenance_path.exists():
        try:
            provenance = read_json(provenance_path)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"provenance JSON parse failed: {exc}")
        else:
            if not isinstance(provenance, dict):
                errors.append("provenance must be a JSON object")
            else:
                require_fields(
                    "provenance",
                    provenance,
                    (
                        "schema_version",
                        "authority_model",
                        "source_of_truth",
                        "generated_artifact_policy",
                        "trust_state",
                        "stale_policy",
                        "fallback_policy",
                        "rollback_path",
                        "current_run_id",
                    ),
                    errors,
                )
                if provenance.get("schema_version") != PROOF_SCHEMA_VERSION:
                    errors.append("provenance schema_version is unsupported")
    if build_report.get("promotion_status") == "promoted":
        if not provenance:
            errors.append("promoted proof requires provenance.json")
        else:
            backup = provenance.get("previous_current_backup")
            if not isinstance(backup, dict):
                errors.append("promoted proof requires provenance previous_current_backup object")
            else:
                require_fields("provenance previous_current_backup", backup, ("path", "sha256", "size"), errors)
                backup_path = resolved(str(backup.get("path", "")))
                if under(backup_path, vault):
                    errors.append("previous_current_backup path resolves inside Obsidian vault")
                if not backup_path.exists():
                    errors.append("previous_current_backup path missing")
                else:
                    if sha256_file(backup_path) != backup.get("sha256"):
                        errors.append("previous_current_backup sha256 mismatch")
                    if backup_path.stat().st_size != backup.get("size"):
                        errors.append("previous_current_backup size mismatch")

    if not errors:
        facts["marker"] = AUTHORITY_PROVEN_MARKER
    facts.update(
        {
            "input_manifest_hash": manifest.get("input_manifest_hash"),
            "manifest_hash": manifest.get("input_manifest_hash"),
            "scanner_sha256": scanner_hash,
            "generated_at": freshness.get("generated_at"),
            "promotion_status": build_report.get("promotion_status"),
            "schema_version": PROOF_SCHEMA_VERSION,
        }
    )
    return not errors, errors, facts


def scan_vault(vault: Path, sidecar: Path, graph: Path, output_dir: Path) -> tuple[bool, dict[str, Any]]:
    context = path_context(vault=vault, sidecar=sidecar, graph=graph, output_dir=output_dir)
    hard_stops: list[str] = []
    if not vault.is_dir():
        hard_stops.append(f"vault path missing: {vault}")
    if not context["checks"]["sidecar_outside_vault"]:
        hard_stops.append(f"sidecar root resolves inside Obsidian vault: {sidecar}")
    if not context["checks"]["graph_outside_vault"]:
        hard_stops.append(f"graph path resolves inside Obsidian vault: {graph}")
    if not context["checks"]["proof_paths_outside_vault"]:
        hard_stops.append("one or more proof artifact paths resolve inside Obsidian vault")
    if hard_stops:
        return False, {"ok": False, "hard_stops": hard_stops, "path_proof": context}

    records: list[dict[str, Any]] = []
    for path in sorted(vault.rglob("*"), key=lambda item: item.as_posix()):
        try:
            if not path.is_file():
                continue
            records.append(classify_record(path, vault))
        except (OSError, UnicodeError, ValueError) as exc:
            records.append(
                {
                    "path": str(path),
                    "resolved_path": str(resolved(path)),
                    "relative_path": path.relative_to(vault).as_posix(),
                    "source_class": "denied",
                    "sha256": None,
                    "mtime_ns": None,
                    "mtime": None,
                    "size": None,
                    "extension": path.suffix.lower(),
                    "skip_reason": f"scan error: {exc}",
                    "privacy_classification": "scan_error",
                }
            )
    indexed = [record for record in records if record["source_class"] == "indexed"]
    scanner_hash = scanner_sha256()
    counts = {
        "indexed": len(indexed),
        "generated": sum(1 for record in records if record["source_class"] == "generated"),
        "denied": sum(1 for record in records if record["source_class"] == "denied"),
        "total": len(records),
    }
    payload = {
        "ok": True,
        "schema_version": SCAN_SCHEMA_VERSION,
        "scanner_sha256": scanner_hash,
        "vault_path": str(vault),
        "sidecar_root": str(sidecar),
        "graph_path": str(graph),
        "path_proof": context,
        "input_manifest_hash": manifest_hash(vault, indexed, scanner_hash),
        "counts": counts,
        "records": records,
    }
    return True, payload


def synthetic_path_preflight(
    *,
    run_root: Path,
    corpus: Path,
    output: Path,
    logs: Path,
    proof: Path,
    vault: Path,
    sidecar: Path,
    current_dir: Path,
) -> tuple[bool, list[str], dict[str, bool]]:
    errors: list[str] = []
    checks = {
        "run_root_under_sidecar_preflight": under(run_root, sidecar / "preflight"),
        "run_root_outside_real_vault": not under(run_root, vault),
        "run_root_outside_current": not under(run_root, current_dir) and run_root != current_dir,
        "corpus_under_run_root": under(corpus, run_root),
        "output_under_run_root": under(output, run_root),
        "logs_under_run_root": under(logs, run_root),
        "proof_under_run_root": under(proof, run_root),
        "output_outside_real_vault": not under(output, vault),
        "output_outside_current": not under(output, current_dir) and output != current_dir,
        "proof_outside_real_vault": not under(proof, vault),
        "proof_outside_current": not under(proof, current_dir) and proof != current_dir,
    }
    for name, ok in checks.items():
        if not ok:
            errors.append(f"path check failed: {name}")
    return not errors, errors, checks


def staged_path_preflight(
    *,
    run_root: Path,
    corpus: Path,
    output: Path,
    logs: Path,
    proof: Path,
    vault: Path,
    sidecar: Path,
    current_dir: Path,
) -> tuple[bool, list[str], dict[str, bool]]:
    errors: list[str] = []
    checks = {
        "run_root_under_sidecar_runs": under(run_root, sidecar / "runs"),
        "run_root_outside_real_vault": not under(run_root, vault),
        "run_root_outside_current": not under(run_root, current_dir) and run_root != current_dir,
        "corpus_under_run_root": under(corpus, run_root),
        "output_under_run_root": under(output, run_root),
        "logs_under_run_root": under(logs, run_root),
        "proof_under_run_root": under(proof, run_root),
        "corpus_outside_real_vault": not under(corpus, vault),
        "corpus_outside_current": not under(corpus, current_dir) and corpus != current_dir,
        "output_outside_real_vault": not under(output, vault),
        "output_outside_current": not under(output, current_dir) and output != current_dir,
        "proof_outside_real_vault": not under(proof, vault),
        "proof_outside_current": not under(proof, current_dir) and proof != current_dir,
    }
    for name, ok in checks.items():
        if not ok:
            errors.append(f"path check failed: {name}")
    return not errors, errors, checks


def write_synthetic_corpus(corpus: Path, *, require_nonempty: bool = False) -> None:
    corpus.mkdir(parents=True, exist_ok=True)
    if require_nonempty:
        files = {
            "atlas-overview.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, atlas, retrieval]\n---\n"
                "# Atlas Overview\n\n"
                "Atlas is a synthetic retrieval project. [[Beacon Service]] coordinates with "
                "[[Cipher Index]] through the Delta Channel.\n\n"
                "Relationship: Atlas owns the Beacon Service. Atlas audits the Cipher Index.\n"
            ),
            "beacon-service.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, beacon, service]\n---\n"
                "# Beacon Service\n\n"
                "Beacon Service publishes health signals to [[Delta Channel]]. "
                "Beacon Service depends on [[Atlas Overview]] for policy and uses [[Echo Ledger]] for provenance.\n"
            ),
            "cipher-index.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, cipher, index]\n---\n"
                "# Cipher Index\n\n"
                "Cipher Index stores synthetic graph facts. [[Beacon Service]] queries Cipher Index, "
                "and [[Foxtrot Review]] validates Cipher Index output.\n"
            ),
            "delta-channel.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, delta, channel]\n---\n"
                "# Delta Channel\n\n"
                "Delta Channel connects [[Beacon Service]] to [[Echo Ledger]]. "
                "Delta Channel reports delivery status back to [[Atlas Overview]].\n"
            ),
            "echo-ledger.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, echo, ledger]\n---\n"
                "# Echo Ledger\n\n"
                "Echo Ledger records synthetic provenance. [[Foxtrot Review]] reads Echo Ledger "
                "and compares entries with [[Cipher Index]].\n"
            ),
            "foxtrot-review.md": (
                "---\nkind: synthetic-note\ntags: [slice2d, review, gate]\n---\n"
                "# Foxtrot Review\n\n"
                "Foxtrot Review is the synthetic quality gate. It approves [[Atlas Overview]] only when "
                "[[Beacon Service]], [[Cipher Index]], [[Delta Channel]], and [[Echo Ledger]] agree.\n"
            ),
        }
    else:
        files = {
            "alpha.md": (
                "# Alpha\n\n"
                "Alpha describes a harmless synthetic source note for Graphify output probing.\n"
                "It links the topic Alpha to the shared topic Delta.\n"
            ),
            "beta.md": (
                "# Beta\n\n"
                "Beta is a second synthetic Markdown note. It references Alpha and Gamma in plain text.\n"
            ),
            "gamma.md": (
                "# Gamma\n\n"
                "Gamma records that the synthetic corpus is sidecar-only and not derived from the real vault.\n"
            ),
        }
    for name, text in files.items():
        (corpus / name).write_text(text, encoding="utf-8")


def file_snapshot(root: Path) -> dict[str, dict[str, int]]:
    if not root.exists():
        return {}
    snapshot: dict[str, dict[str, int]] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        try:
            stat = path.stat()
        except OSError:
            continue
        snapshot[rel] = {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns}
    return snapshot


def input_corpus_write_report(corpus: Path, before: dict[str, dict[str, int]]) -> dict[str, Any]:
    after = file_snapshot(corpus)
    created = sorted(path for path in after if path not in before)
    changed = sorted(
        path
        for path, meta in after.items()
        if path in before and meta != before[path]
    )
    cache_paths = sorted(
        path
        for path in created + changed
        if "cache" in {part.lower() for part in Path(path).parts}
        or "graphify-out" in {part.lower() for part in Path(path).parts}
    )
    return {
        "input_corpus_write_detected": bool(created or changed),
        "input_corpus_created_files": created,
        "input_corpus_changed_files": changed,
        "input_corpus_cache_paths": cache_paths,
        "input_corpus_write_policy": (
            "synthetic_sidecar_input_corpus_may_receive_graphify_cache_writes; "
            "future_real_rebuild_must_stage_indexed_files_under_sidecar_runs_corpus; "
            "never_run_graphify_directly_on_real_vault"
        ),
        "future_real_rebuild_requires_sidecar_staging": True,
    }


def update_input_corpus_write_report(result: dict[str, Any], corpus: Path, before: dict[str, dict[str, int]]) -> None:
    result.update(input_corpus_write_report(corpus, before))


def scan_summary_payload(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": payload.get("ok"),
        "schema_version": payload.get("schema_version"),
        "scanner_sha256": payload.get("scanner_sha256"),
        "vault_path": payload.get("vault_path"),
        "sidecar_root": payload.get("sidecar_root"),
        "graph_path": payload.get("graph_path"),
        "input_manifest_hash": payload.get("input_manifest_hash"),
        "counts": payload.get("counts"),
        "path_proof": payload.get("path_proof"),
    }


def source_class_summary(records: list[dict[str, Any]], source_class: str) -> list[dict[str, Any]]:
    return [
        {
            "relative_path": record["relative_path"],
            "privacy_classification": record["privacy_classification"],
            "skip_reason": record["skip_reason"],
            "size": record["size"],
        }
        for record in sorted(records, key=lambda item: item["relative_path"])
        if record["source_class"] == source_class
    ]


def stage_indexed_records(vault: Path, corpus: Path, scan_payload: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    records = scan_payload.get("records", [])
    indexed = sorted(
        [record for record in records if record.get("source_class") == "indexed"],
        key=lambda item: item["relative_path"],
    )
    errors: list[str] = []
    staged_records: list[dict[str, Any]] = []
    corpus.mkdir(parents=True, exist_ok=True)
    for record in indexed:
        rel = Path(str(record["relative_path"]))
        if rel.is_absolute() or ".." in rel.parts:
            errors.append(f"indexed record has unsafe relative path: {record['relative_path']}")
            continue
        src = resolved(record["resolved_path"])
        dst = resolved(corpus / rel)
        if not under(src, vault):
            errors.append(f"indexed source path escapes vault: {src}")
            continue
        if not under(dst, corpus):
            errors.append(f"staged destination escapes corpus: {dst}")
            continue
        if not src.exists() or not src.is_file():
            errors.append(f"indexed source path missing: {src}")
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        staged_sha = sha256_file(dst)
        expected_sha = str(record["sha256"])
        if staged_sha != expected_sha:
            errors.append(f"staged sha256 mismatch: {record['relative_path']}")
        staged_records.append(
            {
                "relative_path": record["relative_path"],
                "source_path": str(src),
                "staged_path": str(dst),
                "source_sha256": expected_sha,
                "staged_sha256": staged_sha,
                "source_size": record["size"],
                "staged_size": dst.stat().st_size,
                "sha256_match": staged_sha == expected_sha,
            }
        )
    report = {
        "ok": not errors,
        "source_vault_path": str(vault),
        "staged_corpus_path": str(corpus),
        "source_indexed_count": len(indexed),
        "staged_file_count": len(staged_records),
        "staged_file_count_matches_indexed_count": len(staged_records) == len(indexed),
        "copied_generated_count": 0,
        "copied_denied_count": 0,
        "all_staged_hashes_match": all(item["sha256_match"] for item in staged_records),
        "records": staged_records,
        "errors": errors,
    }
    if report["staged_file_count"] != report["source_indexed_count"]:
        report["ok"] = False
        errors.append("staged file count does not equal indexed source count")
    if not report["all_staged_hashes_match"]:
        report["ok"] = False
    return bool(report["ok"]), report


def run_logged(command: list[str], *, stdout_path: Path, stderr_path: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    with stdout_path.open("w", encoding="utf-8") as stdout_handle, stderr_path.open("w", encoding="utf-8") as stderr_handle:
        return subprocess.run(
            command,
            check=False,
            text=True,
            stdout=stdout_handle,
            stderr=stderr_handle,
            env=env,
            timeout=timeout,
        )


def find_graph_output(output: Path) -> Path | None:
    candidates = (
        output / "graphify-out" / "graph.json",
        output / "graph.json",
    )
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return resolved(candidate)
    graph_files = sorted(output.rglob("graph.json"), key=lambda item: item.as_posix())
    return resolved(graph_files[0]) if graph_files else None


def validate_synthetic_graph_sources(graph: Path, corpus: Path, run_root: Path, vault: Path, current_dir: Path) -> list[str]:
    errors: list[str] = []
    try:
        candidates = graph_source_path_candidates(graph)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"synthetic graph source scan failed: {exc}"]
    for candidate in candidates:
        raw = candidate.strip()
        if not raw:
            continue
        candidate_path = Path(raw)
        if candidate_path.is_absolute():
            resolved_candidate = resolved(candidate_path)
            if under(resolved_candidate, vault):
                errors.append(f"synthetic graph references real vault path: {raw}")
                continue
            if under(resolved_candidate, current_dir) or resolved_candidate == current_dir:
                errors.append(f"synthetic graph references current path: {raw}")
                continue
            if not under(resolved_candidate, run_root):
                errors.append(f"synthetic graph references path outside synthetic run root: {raw}")
                continue
            if not under(resolved_candidate, corpus):
                errors.append(f"synthetic graph references non-corpus synthetic artifact: {raw}")
                continue
            rel = resolved_candidate.relative_to(corpus).as_posix()
        else:
            rel = raw.replace("\\", "/").lstrip("/")
            resolved_candidate = corpus / rel
        privacy, reason = privacy_class_for_path(resolved_candidate, rel)
        if privacy != "approved_markdown":
            errors.append(f"synthetic graph references non-indexable source path: {raw} ({reason or privacy})")
    return errors


def command_argument_path_errors(command: list[str], *, run_root: Path, corpus: Path, output: Path, vault: Path, current_dir: Path) -> list[str]:
    errors: list[str] = []
    for item in command:
        if item.startswith("-"):
            continue
        path = Path(item)
        if not path.is_absolute():
            continue
        candidate = resolved(path)
        if under(candidate, vault):
            errors.append(f"Graphify command argument includes real vault path: {candidate}")
        if under(candidate, current_dir) or candidate == current_dir:
            errors.append(f"Graphify command argument includes current path: {candidate}")
        if candidate not in {corpus, output} and under(candidate, run_root):
            continue
        if candidate not in {corpus, output} and not under(candidate, run_root):
            errors.append(f"Graphify command argument outside synthetic run root: {candidate}")
    return errors


def provider_key_presence(env: dict[str, str]) -> dict[str, bool]:
    return {key: bool(env.get(key)) for key in PROVIDER_ENV_KEYS}


def backend_key_presence(env: dict[str, str]) -> dict[str, bool]:
    return {key: bool(env.get(key)) for key in BACKEND_ENV_KEYS}


def redact_text(text: str) -> str:
    redacted = text
    for pattern in SECRET_REDACTION_PATTERNS:
        if pattern.pattern.startswith("(Authorization"):
            redacted = pattern.sub(r"\1[REDACTED_SECRET]", redacted)
        elif "api" in pattern.pattern.lower() or "token" in pattern.pattern.lower():
            redacted = pattern.sub(r"\1[REDACTED_SECRET]", redacted)
        else:
            redacted = pattern.sub("[REDACTED_SECRET_OR_URL]", redacted)
    return redacted


def graphify_executable_path() -> str | None:
    if CANONICAL_GRAPHIFY_EXECUTABLE.exists() and os.access(CANONICAL_GRAPHIFY_EXECUTABLE, os.X_OK):
        return str(CANONICAL_GRAPHIFY_EXECUTABLE)
    return None


def graphify_runtime_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base_env or os.environ)
    if env.get("AGENT_RETRIEVAL_ALLOW_PROVIDER_NETWORK") != "1":
        for key in BACKEND_ENV_KEYS:
            env.pop(key, None)
        env["AGENT_RETRIEVAL_PROVIDER_ENV_SCRUBBED"] = "1"
    return env


def graphify_python_executable(graphify_path: str | None) -> str | None:
    if not graphify_path:
        return None
    path = Path(graphify_path)
    try:
        first_line = path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    if not first_line.startswith("#!"):
        return None
    shebang = first_line[2:].strip()
    if not shebang:
        return None
    parts = shlex.split(shebang)
    if not parts:
        return None
    if Path(parts[0]).name == "env" and len(parts) > 1:
        return shutil.which(parts[1]) or parts[1]
    return parts[0]


def run_text(command: list[str], *, timeout: int = 10) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(command, check=False, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def python_importable(python: str | None, package: str) -> bool | None:
    if not python:
        return None
    code = (
        "import importlib.util, sys; "
        f"sys.exit(0 if importlib.util.find_spec({package!r}) else 1)"
    )
    return run_text([python, "-c", code], timeout=10)[0] == 0


def pip_status(python: str | None) -> dict[str, Any]:
    if not python:
        return {"pip_present": None, "externally_managed": None, "safe_next_command": None}
    uv_path = shutil.which("uv")
    pip_code, pip_stdout, _ = run_text([python, "-m", "pip", "--version"], timeout=10)
    stdlib_code, stdlib_stdout, _ = run_text(
        [python, "-c", "import sysconfig; print(sysconfig.get_paths().get('stdlib', ''))"],
        timeout=10,
    )
    externally_managed = False
    if stdlib_code == 0 and stdlib_stdout:
        externally_managed = (Path(stdlib_stdout) / "EXTERNALLY-MANAGED").exists()
    if uv_path:
        safe_next = f"{uv_path} tool install graphifyy --with openai --force"
    elif pip_code != 0:
        safe_next = (
            "Create an isolated venv, install graphify/openai there, then point the wrapper at that tool-local Graphify."
        )
    elif externally_managed:
        safe_next = (
            f"{python} -m venv /home/jeremy/.local/share/graphify-authority-venv && "
            "/home/jeremy/.local/share/graphify-authority-venv/bin/python -m pip install graphifyy openai"
        )
    else:
        safe_next = f"{python} -m pip install --user openai"
    return {
        "pip_present": pip_code == 0,
        "pip_version": pip_stdout if pip_code == 0 else None,
        "uv_present": bool(uv_path),
        "uv_executable": uv_path,
        "externally_managed": externally_managed,
        "safe_next_command": safe_next,
    }


def local_ollama_reachable(timeout_seconds: float = 0.2) -> bool:
    import socket

    try:
        with socket.create_connection(("127.0.0.1", 11434), timeout=timeout_seconds):
            return True
    except OSError:
        return False


def backend_doctor_payload(env: dict[str, str] | None = None, *, backend_override: str | None = None) -> dict[str, Any]:
    env = env or load_paths_env()
    graphify_path = graphify_executable_path()
    graphify_python = graphify_python_executable(graphify_path)
    if graphify_path:
        version_code, version_stdout, version_stderr = run_text([graphify_path, "--version"], timeout=10)
    else:
        version_code, version_stdout, version_stderr = 127, "", "canonical graphify executable missing"
    current_python = sys.executable
    graphify_openai = python_importable(graphify_python, "openai")
    current_openai = python_importable(current_python, "openai")
    selected_backend = backend_override or "auto"
    provider_keys = provider_key_presence(env)
    backend_keys = backend_key_presence(env)
    if backend_override is None and not any(provider_keys.values()):
        selected_backend = "ollama_no_provider_key_env"
    pip = pip_status(graphify_python)
    reasons: list[str] = []
    if version_code != 0:
        reasons.append("graphify_version_unavailable")
    if selected_backend.startswith("ollama") and graphify_openai is False:
        reasons.append("backend_dependency_missing: openai package is not importable by Graphify Python")
    if selected_backend.startswith("ollama") and not local_ollama_reachable():
        reasons.append("ollama_backend_not_reachable_on_127.0.0.1_11434")
    return {
        "ok": not reasons,
        "reasons": reasons,
        "current_python_executable": current_python,
        "graphify_executable": graphify_path,
        "graphify_python_executable": graphify_python,
        "graphify_version": version_stdout if version_code == 0 else None,
        "graphify_version_stderr_present": bool(version_stderr),
        "openai_importable_in_graphify_python": graphify_openai,
        "openai_importable_in_current_python": current_openai,
        "ollama_backend_selected_or_available": selected_backend.startswith("ollama")
        or bool(env.get("OLLAMA_API_KEY")),
        "ollama_reachable_127_0_0_1_11434": local_ollama_reachable(),
        "ollama_api_key_present": bool(env.get("OLLAMA_API_KEY")),
        "provider_key_env_present": provider_keys,
        "backend_key_env_present": backend_keys,
        "selected_backend_without_key_values": selected_backend,
        "pip": pip,
        "safe_next_command_if_dependency_missing": pip.get("safe_next_command")
        if graphify_openai is False
        else None,
    }


def semantic_warning_lines(*texts: str) -> list[str]:
    warnings: list[str] = []
    for text in texts:
        for line in text.splitlines():
            lower = line.lower()
            if any(keyword in lower for keyword in SEMANTIC_WARNING_KEYWORDS):
                warnings.append(redact_text(line))
    return warnings


def semantic_failure_status(
    *,
    node_count: int | None,
    edge_count: int | None,
    warnings: list[str],
    openai_importable: bool | None,
) -> tuple[str | None, list[str]]:
    reasons: list[str] = []
    lowered = "\n".join(warnings).lower()
    if openai_importable is False and ("openai" in lowered or "requires" in lowered):
        return "backend_dependency_missing", ["openai package is not importable by Graphify Python"]
    if any(marker in lowered for marker in SEMANTIC_FAILURE_MARKERS):
        reasons.append("semantic chunk failure/truncation detected in Graphify output")
    if any("requires" in line.lower() or "missing" in line.lower() or "error" in line.lower() for line in warnings):
        reasons.append("dependency or backend warning detected in Graphify stderr")
    if node_count is None or node_count <= 0:
        reasons.append("nonempty synthetic corpus produced zero graph nodes")
    if edge_count is None or edge_count <= 0:
        reasons.append("nonempty synthetic corpus produced zero graph edges")
    if reasons:
        if node_count is None or node_count <= 0:
            return "semantic_quality_failed_empty_graph", reasons
        if edge_count is None or edge_count <= 0:
            return "semantic_quality_failed_no_edges", reasons
        return "semantic_chunk_failure", reasons
    return None, []


def build_synthetic_proof(
    *,
    corpus: Path,
    run_root: Path,
    output: Path,
    proof: Path,
    graph: Path,
    command: list[str],
    stdout_log: Path,
    stderr_log: Path,
    graphify_version: str,
    rollback_path: str,
    promotion_status: str = "synthetic_valid",
    authority_model: str = "synthetic preflight only",
    source_of_truth: str | None = None,
    generated_artifact_policy: str = "sidecar preflight only; never current",
    trust_state: str = "synthetic_valid_only",
) -> tuple[bool, list[str], dict[str, Any]]:
    ok_scan, scan_payload = scan_vault(corpus, run_root, graph, proof)
    if not ok_scan:
        return False, scan_payload.get("hard_stops", ["synthetic scan failed"]), {}

    records = scan_payload["records"]
    indexed = [
        {
            "relative_path": record["relative_path"],
            "source_class": record["source_class"],
            "privacy_classification": record["privacy_classification"],
            "sha256": record["sha256"],
            "mtime_ns": record["mtime_ns"],
            "size": record["size"],
            "extension": record["extension"],
        }
        for record in records
        if record["source_class"] == "indexed"
    ]
    generated = [record for record in records if record["source_class"] == "generated"]
    denied = [record for record in records if record["source_class"] == "denied"]
    input_hash = scan_payload["input_manifest_hash"]
    scanner_hash = scan_payload["scanner_sha256"]
    graph_sha = sha256_file(graph)
    graph_size = graph.stat().st_size
    newest_indexed = max((int(record["mtime_ns"]) for record in indexed), default=0)
    graph_mtime = graph.stat().st_mtime_ns
    node_count, edge_count = graph_counts(graph)
    generated_at = utc_now()

    manifest = {
        "schema_version": PROOF_SCHEMA_VERSION,
        "vault_path": str(corpus),
        "sidecar_root": str(run_root),
        "graph_path": str(graph),
        "scanner_sha256": scanner_hash,
        "input_manifest_hash": input_hash,
        "generated_at": generated_at,
        "indexed_count": len(indexed),
        "generated_count": len(generated),
        "denied_count": len(denied),
        "indexed_records": indexed,
        "denied_summary": [{"relative_path": item["relative_path"], "skip_reason": item["skip_reason"]} for item in denied],
        "generated_summary": [{"relative_path": item["relative_path"], "skip_reason": item["skip_reason"]} for item in generated],
        "path_policy": {
            "sidecar_outside_vault": True,
            "graph_under_sidecar": under(graph, run_root),
            "graph_outside_vault": not under(graph, corpus),
            "proof_paths_outside_vault": not under(proof, corpus),
        },
    }
    manifest["manifest_sha256"] = canonical_payload_sha256(manifest, drop_key="manifest_sha256")

    freshness = {
        "schema_version": PROOF_SCHEMA_VERSION,
        "status": "pass",
        "generated_at": generated_at,
        "vault_path": str(corpus),
        "graph_path": str(graph),
        "input_manifest_hash": input_hash,
        "scanner_sha256": scanner_hash,
        "graph_sha256": graph_sha,
        "graph_size_bytes": graph_size,
        "newest_indexed_mtime_ns": newest_indexed,
        "graph_built_at": graph_mtime,
        "fresh_after_all_indexed_sources": graph_mtime > newest_indexed,
        "denied_files_excluded": True,
        "generated_files_excluded": True,
        "sidecar_only": True,
        "result": "pass",
    }
    build_report = {
        "schema_version": PROOF_SCHEMA_VERSION,
        "status": "pass",
        "generated_at": generated_at,
        "graphify_version": graphify_version,
        "graphify_executable": command[0] if command else None,
        "command_used": shell_command(command),
        "command_policy": {flag: True for flag in COMMAND_POLICY_FLAGS},
        "input_manifest_hash": input_hash,
        "scanner_sha256": scanner_hash,
        "vault_path": str(corpus),
        "sidecar_root": str(run_root),
        "run_dir": str(run_root),
        "stdout_log": str(stdout_log),
        "stderr_log": str(stderr_log),
        "graph_output_path": str(graph),
        "graph_sha256": graph_sha,
        "graph_size_bytes": graph_size,
        "node_count": node_count,
        "edge_count": edge_count,
        "promotion_status": promotion_status,
        "privacy_gate_status": "pass",
        "freshness_gate_status": "pass",
    }
    provenance = {
        "schema_version": PROOF_SCHEMA_VERSION,
        "authority_model": authority_model,
        "source_of_truth": source_of_truth or str(corpus),
        "generated_artifact_policy": generated_artifact_policy,
        "trust_state": trust_state,
        "stale_policy": "real current graph remains unavailable unless current proof validates",
        "fallback_policy": MARKER,
        "rollback_path": rollback_path,
        "current_run_id": run_root.name,
    }

    proof.mkdir(parents=True, exist_ok=True)
    write_json(proof / "manifest.json", manifest)
    write_json(proof / "freshness.json", freshness)
    write_json(proof / "build-report.json", build_report)
    write_json(proof / "provenance.json", provenance)
    ok, reasons, facts = validate_proof_dir(proof, vault_override=corpus, graph_override=graph, sidecar_override=run_root)
    return ok, reasons, facts


def proof_check(proof_dir_override: str | None = None) -> tuple[bool, list[str], dict[str, Any]]:
    env = load_paths_env()
    reasons: list[str] = []

    vault_raw = env.get("OBSIDIAN_VAULT_PATH")
    graph_raw = env.get("GRAPHIFY_GRAPH_JSON")
    sidecar_raw = env.get("GRAPHIFY_ARTIFACT_ROOT")
    output_raw = env.get("GRAPHIFY_OUTPUT_DIR")

    if not vault_raw:
        reasons.append("missing OBSIDIAN_VAULT_PATH")
    if not graph_raw:
        reasons.append("missing GRAPHIFY_GRAPH_JSON")

    vault = resolved(vault_raw) if vault_raw else None
    graph = resolved(graph_raw) if graph_raw else None
    output_dir = resolved(output_raw) if output_raw else (graph.parent if graph else None)
    sidecar = resolved(sidecar_raw) if sidecar_raw else (
        output_dir.parent if output_dir and output_dir.name == "current" else output_dir
    )

    facts: dict[str, Any] = {
        "marker": MARKER,
        "paths_env": str(PATHS_ENV),
        "vault_path": str(vault) if vault else None,
        "graph_path": str(graph) if graph else None,
        "sidecar_root": str(sidecar) if sidecar else None,
        "proof_dir": str(output_dir) if output_dir else None,
    }

    if not PATHS_ENV.exists():
        reasons.append(f"paths env missing: {PATHS_ENV}")
    elif not PATHS_ENV.is_file():
        reasons.append(f"paths env is not a regular file: {PATHS_ENV}")
    if vault and not vault.is_dir():
        reasons.append(f"vault path missing: {vault}")
    if graph:
        if not graph.exists():
            reasons.append(f"graph missing: {graph}")
        elif graph.stat().st_size <= 0:
            reasons.append(f"graph empty: {graph}")
    if graph and sidecar and not under(graph, sidecar):
        reasons.append(f"graph path not under sidecar root: {graph}")
    if graph and vault and under(graph, vault):
        reasons.append(f"graph path resolves inside Obsidian vault: {graph}")

    if reasons:
        return False, reasons, facts

    assert output_dir is not None
    proof_dir = resolved(proof_dir_override) if proof_dir_override else output_dir
    ok, proof_reasons, proof_facts = validate_proof_dir(
        proof_dir,
        vault_override=vault,
        graph_override=graph,
        sidecar_override=sidecar,
    )
    if proof_dir_override is None:
        strict_reasons = current_authority_reasons(proof_dir, proof_facts, env)
        if strict_reasons:
            proof_facts["marker"] = MARKER
            return False, proof_reasons + strict_reasons, proof_facts
    return ok, proof_reasons, proof_facts


def current_authority_reasons(proof_dir: Path, facts: dict[str, Any], env: dict[str, str]) -> list[str]:
    reasons: list[str] = []
    env_graph = resolved(env["GRAPHIFY_GRAPH_JSON"])
    env_output = resolved(env.get("GRAPHIFY_OUTPUT_DIR", env_graph.parent))
    env_sidecar = resolved(env.get("GRAPHIFY_ARTIFACT_ROOT", env_output.parent))
    env_vault = resolved(env["OBSIDIAN_VAULT_PATH"])
    fact_graph = resolved(facts.get("graph_path") or "")
    fact_proof = resolved(facts.get("proof_dir") or proof_dir)
    fact_sidecar = resolved(facts.get("sidecar_root") or "")
    fact_vault = resolved(facts.get("vault_path") or "")
    promotion = str(facts.get("promotion_status") or "").lower()

    if proof_dir != env_output or fact_proof != env_output:
        reasons.append("current authority proof_dir does not match GRAPHIFY_OUTPUT_DIR/current proof")
    if fact_graph != env_graph:
        reasons.append("current authority graph_path does not match GRAPHIFY_GRAPH_JSON")
    if fact_sidecar != env_sidecar:
        reasons.append("current authority sidecar_root does not match GRAPHIFY_ARTIFACT_ROOT")
    if fact_vault != env_vault:
        reasons.append("current authority vault_path does not match OBSIDIAN_VAULT_PATH")
    if promotion not in CURRENT_AUTHORITY_PROMOTION_STATUSES:
        reasons.append("current authority promotion_status is not promoted")
    return reasons


def print_failure(reasons: list[str], facts: dict[str, Any], *, stream: Any = sys.stdout) -> None:
    print(MARKER, file=stream)
    print(f"vault_path={facts.get('vault_path')}", file=stream)
    print(f"graph_path={facts.get('graph_path')}", file=stream)
    print(f"proof_dir={facts.get('proof_dir')}", file=stream)
    for reason in reasons:
        print(f"reason={redact_text(reason)}", file=stream)


def sanitized_reasons(reasons: list[str]) -> list[str]:
    return [redact_text(reason) for reason in reasons]


def cmd_doctor(args: argparse.Namespace) -> int:
    ok, reasons, facts = proof_check(args.proof_dir)
    if args.json:
        print(json.dumps({"ok": ok, "reasons": sanitized_reasons(reasons), "facts": facts}, indent=2))
    elif ok:
        if not args.quiet:
            print("OK Graphify retrieval proof passed")
            print(f"graph_path={facts.get('graph_path')}")
            print(f"manifest_hash={facts.get('manifest_hash')}")
            print(f"generated_at={facts.get('generated_at')}")
    else:
        print_failure(reasons, facts)
    return 0 if ok else 1


def cmd_validate_proof(args: argparse.Namespace) -> int:
    ok, reasons, facts = validate_proof_dir(resolved(args.proof_dir))
    payload = {"ok": ok, "reasons": sanitized_reasons(reasons), "facts": facts}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    elif ok:
        print("OK proof validation passed")
        print(f"proof_dir={facts.get('proof_dir')}")
        print(f"graph_path={facts.get('graph_path')}")
        print(f"input_manifest_hash={facts.get('input_manifest_hash')}")
    else:
        print("PROOF_INVALID")
        print(f"proof_dir={facts.get('proof_dir')}")
        for reason in reasons:
            print(f"reason={redact_text(reason)}")
    return 0 if ok else 1


def cmd_query(args: argparse.Namespace) -> int:
    ok, reasons, facts = proof_check()
    if not ok:
        print_failure(reasons, facts, stream=sys.stderr)
        return 1

    query = " ".join(args.query) if args.query else "gateway provider routing memory skills"
    marker = str(facts.get("marker") or MARKER)
    is_authoritative = marker == AUTHORITY_PROVEN_MARKER
    authority_label = "PROVEN" if is_authoritative else "STALE_OR_UNPROVEN"
    print(f"retrieval_authority={authority_label}")
    print(f"proof_marker={marker}")
    print(f"graph_path={facts.get('graph_path')}")
    print(f"manifest_hash={facts.get('manifest_hash')}")
    print(f"generated_at={facts.get('generated_at')}")
    if getattr(args, "require_authoritative", False) and not is_authoritative:
        print("reason=proof marker is not authoritative", file=sys.stderr)
        return 1
    graphify_path = graphify_executable_path()
    if not graphify_path:
        print_failure(["canonical graphify executable missing or not executable"], facts, stream=sys.stderr)
        return 1
    try:
        return subprocess.run(
            [graphify_path, "query", query, "--graph", str(facts["graph_path"]), "--budget", str(args.budget)],
            check=False,
            env=graphify_runtime_env(),
            timeout=args.timeout,
        ).returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        print_failure([f"graphify query failed before authority-safe result: {exc}"], facts, stream=sys.stderr)
        return 1


def cmd_scan(args: argparse.Namespace) -> int:
    env = load_paths_env()
    vault = resolved(args.vault or env["OBSIDIAN_VAULT_PATH"])
    graph = resolved(args.graph_path or env["GRAPHIFY_GRAPH_JSON"])
    output_dir = resolved(args.proof_dir or env.get("GRAPHIFY_OUTPUT_DIR", graph.parent))
    sidecar = resolved(args.sidecar_root or env.get("GRAPHIFY_ARTIFACT_ROOT", output_dir.parent))

    ok, payload = scan_vault(vault, sidecar, graph, output_dir)
    if args.classify_path:
        payload["classification_samples"] = [
            classify_sample(sample, vault) for sample in args.classify_path
        ]
    if args.summary and ok:
        summary = {
            "ok": payload["ok"],
            "schema_version": payload["schema_version"],
            "scanner_sha256": payload["scanner_sha256"],
            "vault_path": payload["vault_path"],
            "sidecar_root": payload["sidecar_root"],
            "graph_path": payload["graph_path"],
            "input_manifest_hash": payload["input_manifest_hash"],
            "counts": payload["counts"],
            "path_proof": payload["path_proof"],
            "classification_samples": payload.get("classification_samples", []),
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if ok else 1


def cmd_backend_doctor(args: argparse.Namespace) -> int:
    payload = backend_doctor_payload()
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"ok={str(payload['ok']).lower()}")
        print(f"graphify_executable={payload.get('graphify_executable')}")
        print(f"graphify_python_executable={payload.get('graphify_python_executable')}")
        print(f"current_python_executable={payload.get('current_python_executable')}")
        print(f"graphify_version={payload.get('graphify_version')}")
        print(f"openai_importable_in_graphify_python={payload.get('openai_importable_in_graphify_python')}")
        print(f"openai_importable_in_current_python={payload.get('openai_importable_in_current_python')}")
        print(f"ollama_backend_selected_or_available={payload.get('ollama_backend_selected_or_available')}")
        print(f"ollama_reachable_127_0_0_1_11434={payload.get('ollama_reachable_127_0_0_1_11434')}")
        print(f"ollama_api_key_present={payload.get('ollama_api_key_present')}")
        print(f"provider_key_env_present={json.dumps(payload.get('provider_key_env_present'), sort_keys=True)}")
        for reason in payload.get("reasons", []):
            print(f"reason={reason}")
        if payload.get("safe_next_command_if_dependency_missing"):
            print(f"safe_next_command={payload['safe_next_command_if_dependency_missing']}")
    return 0 if payload["ok"] else 1


def cmd_preflight_rebuild(args: argparse.Namespace) -> int:
    env = load_paths_env()
    vault = resolved(args.vault or env["OBSIDIAN_VAULT_PATH"])
    graph = resolved(args.graph_path or env["GRAPHIFY_GRAPH_JSON"])
    output_dir = resolved(args.proof_dir or env.get("GRAPHIFY_OUTPUT_DIR", graph.parent))
    sidecar = resolved(args.sidecar_root or env.get("GRAPHIFY_ARTIFACT_ROOT", output_dir.parent))
    current_dir = output_dir

    if args.synthetic_run and args.staged_run:
        print(json.dumps({"ok": False, "status": "invalid_arguments", "reasons": ["choose only one of --synthetic-run or --staged-run"]}, indent=2, sort_keys=True))
        return 2

    if args.staged_run:
        run_id = args.run_id or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_root = resolved(sidecar / "runs" / run_id)
        corpus = run_root / "corpus"
        output = run_root / "output"
        logs = run_root / "logs"
        proof = run_root / "proof"
        final_report_path = run_root / "final-report.json"
        graphify_command_path = run_root / "graphify-command.json"
        staging_report_path = run_root / "staging-report.json"
        result: dict[str, Any] = {
            "ok": False,
            "status": "started",
            "run_id": run_id,
            "run_root": str(run_root),
            "corpus_path": str(corpus),
            "output_path": str(output),
            "logs_path": str(logs),
            "proof_path": str(proof),
            "real_vault_path": str(vault),
            "current_dir": str(current_dir),
            "current_graph": str(graph),
            "forbidden_commands": list(FORBIDDEN_COMMAND_FRAGMENTS),
            "future_real_rebuild_requires_sidecar_staging": True,
        }

        path_ok, path_errors, path_checks = staged_path_preflight(
            run_root=run_root,
            corpus=corpus,
            output=output,
            logs=logs,
            proof=proof,
            vault=vault,
            sidecar=sidecar,
            current_dir=current_dir,
        )
        result["path_checks"] = path_checks
        if not path_ok:
            result["status"] = "blocked_by_path_policy"
            result["reasons"] = path_errors
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        run_root.mkdir(parents=True, exist_ok=False)
        output.mkdir(parents=True, exist_ok=True)
        logs.mkdir(parents=True, exist_ok=True)
        proof.mkdir(parents=True, exist_ok=True)
        (run_root / "home").mkdir(parents=True, exist_ok=True)
        (run_root / "xdg-config").mkdir(parents=True, exist_ok=True)
        (run_root / "xdg-cache").mkdir(parents=True, exist_ok=True)

        run_graph_path = output / "graphify-out" / "graph.json"
        ok_scan, source_scan = scan_vault(vault, sidecar, graph, output_dir)
        result["source_scan_summary"] = scan_summary_payload(source_scan)
        if not ok_scan:
            result["status"] = "source_scan_failed"
            result["reasons"] = source_scan.get("hard_stops", ["source scan failed"])
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        source_records = source_scan["records"]
        write_json(run_root / "denied-summary.json", {"records": source_class_summary(source_records, "denied")})
        write_json(run_root / "generated-summary.json", {"records": source_class_summary(source_records, "generated")})

        staging_ok, staging_report = stage_indexed_records(vault, corpus, source_scan)
        ok_staged_scan, staged_scan = scan_vault(corpus, run_root, run_graph_path, proof)
        staging_report["staged_scan_summary"] = scan_summary_payload(staged_scan)
        staging_report["staging_manifest_hash"] = staged_scan.get("input_manifest_hash") if ok_staged_scan else None
        staging_report["source_input_manifest_hash"] = source_scan.get("input_manifest_hash")
        staging_report["staged_corpus_outside_real_vault"] = not under(corpus, vault)
        staging_report["staged_corpus_outside_current"] = not under(corpus, current_dir) and corpus != current_dir
        staging_report["staged_corpus_under_run_root"] = under(corpus, run_root)
        write_json(staging_report_path, staging_report)
        write_json(run_root / "manifest-candidate.json", staged_scan if ok_staged_scan else {"ok": False, "reason": "staged scan failed"})
        result["staging_report"] = {
            "ok": staging_ok and ok_staged_scan,
            "staged_file_count": staging_report["staged_file_count"],
            "source_indexed_count": staging_report["source_indexed_count"],
            "staging_manifest_hash": staging_report.get("staging_manifest_hash"),
            "source_input_manifest_hash": staging_report.get("source_input_manifest_hash"),
            "all_staged_hashes_match": staging_report["all_staged_hashes_match"],
            "staged_corpus_outside_real_vault": staging_report["staged_corpus_outside_real_vault"],
            "staged_corpus_outside_current": staging_report["staged_corpus_outside_current"],
            "errors": staging_report["errors"],
        }
        if not staging_ok or not ok_staged_scan:
            result["status"] = "staging_failed"
            result["reasons"] = staging_report["errors"] or staged_scan.get("hard_stops", ["staged scan failed"])
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        corpus_before_graphify = file_snapshot(corpus)
        graphify_path = graphify_executable_path()
        if not graphify_path:
            result["status"] = "blocked_by_graphify_executable"
            result["reasons"] = ["canonical graphify executable missing or not executable"]
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        staged_env = graphify_runtime_env()
        staged_env.update(
            {
                "HOME": str(run_root / "home"),
                "XDG_CONFIG_HOME": str(run_root / "xdg-config"),
                "XDG_CACHE_HOME": str(run_root / "xdg-cache"),
                "GRAPHIFY_HOME": str(run_root / "graphify-home"),
            }
        )

        version_stdout = logs / "graphify-version.stdout.log"
        version_stderr = logs / "graphify-version.stderr.log"
        help_stdout = logs / "graphify-help.stdout.log"
        help_stderr = logs / "graphify-help.stderr.log"
        version_proc = run_logged(
            [graphify_path, "--version"],
            stdout_path=version_stdout,
            stderr_path=version_stderr,
            env=staged_env,
            timeout=min(args.timeout, 60),
        )
        help_proc = run_logged(
            [graphify_path, "--help"],
            stdout_path=help_stdout,
            stderr_path=help_stderr,
            env=staged_env,
            timeout=min(args.timeout, 60),
        )
        graphify_version = version_stdout.read_text(encoding="utf-8", errors="replace").strip()
        help_text = help_stdout.read_text(encoding="utf-8", errors="replace")
        if version_proc.returncode != 0 or help_proc.returncode != 0:
            result["status"] = "blocked_by_graphify_help"
            result["reasons"] = ["graphify --version or graphify --help failed"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if "extract <path>" not in help_text or "--out DIR" not in help_text or "writes <DIR>/graphify-out/" not in help_text:
            result["status"] = "blocked_by_graphify_output_help"
            result["reasons"] = ["graphify help does not prove extract --out writes under <DIR>/graphify-out/"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        backend = args.backend or "ollama"
        model_flag_supported = "--model M" in help_text
        model_used = args.model if args.model and model_flag_supported else None
        command = [
            graphify_path,
            "extract",
            str(corpus),
            "--out",
            str(output),
            "--no-cluster",
            "--max-workers",
            "1",
            "--max-concurrency",
            "1",
            "--api-timeout",
            str(args.api_timeout),
            "--backend",
            backend,
        ]
        if model_used:
            command.extend(["--model", model_used])
        command_ok, forbidden_hits = command_policy_ok(command)
        arg_errors = command_argument_path_errors(
            command,
            run_root=run_root,
            corpus=corpus,
            output=output,
            vault=vault,
            current_dir=current_dir,
        )
        command_payload = {
            "command_used": shell_command(command),
            "backend": backend,
            "requested_model": args.model,
            "model_flag_supported": model_flag_supported,
            "model_used": model_used,
            "forbidden_fragment_hits": forbidden_hits,
            "argument_path_errors": arg_errors,
            "input_corpus_under_sidecar_runs": under(corpus, sidecar / "runs"),
            "output_under_sidecar_runs": under(output, sidecar / "runs"),
            "input_corpus_outside_real_vault": not under(corpus, vault),
            "output_outside_real_vault": not under(output, vault),
            "output_outside_current": not under(output, current_dir),
            "provider_key_env_present": provider_key_presence(staged_env),
            "backend_key_env_present": backend_key_presence(staged_env),
        }
        write_json(graphify_command_path, command_payload)
        result["graphify_command"] = command_payload
        if not command_ok or arg_errors:
            result["status"] = "blocked_by_command_policy"
            result["reasons"] = forbidden_hits + arg_errors
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        backend_doctor = backend_doctor_payload(staged_env, backend_override=backend)
        result["backend_doctor"] = backend_doctor
        if backend == "ollama" and backend_doctor.get("openai_importable_in_graphify_python") is False:
            result["status"] = "backend_dependency_missing"
            result["reasons"] = ["openai package is not importable by Graphify Python"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        extract_stdout = logs / "graphify-extract.stdout.log"
        extract_stderr = logs / "graphify-extract.stderr.log"
        try:
            extract_proc = run_logged(
                command,
                stdout_path=extract_stdout,
                stderr_path=extract_stderr,
                env=staged_env,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            result["status"] = "graphify_extract_timeout"
            result["reasons"] = [f"graphify extract timed out after {exc.timeout} seconds"]
            result["extract_stdout_log"] = str(extract_stdout)
            result["extract_stderr_log"] = str(extract_stderr)
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        result["graphify_extract"] = {
            "exit_code": extract_proc.returncode,
            "stdout_log": str(extract_stdout),
            "stderr_log": str(extract_stderr),
        }
        graph_output = find_graph_output(output)
        result["graph_output_path"] = str(graph_output) if graph_output else None
        stdout_text = extract_stdout.read_text(encoding="utf-8", errors="replace")
        stderr_text = extract_stderr.read_text(encoding="utf-8", errors="replace")
        semantic_warnings = semantic_warning_lines(stdout_text, stderr_text)
        result["semantic_warnings"] = semantic_warnings
        if graph_output is None:
            result["status"] = "graphify_extract_produced_no_graph"
            result["reasons"] = ["no graph.json was produced under run output/"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if extract_proc.returncode != 0:
            result["status"] = "graphify_extract_failed"
            result["reasons"] = [f"graphify extract exited {extract_proc.returncode}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if not under(graph_output, output):
            result["status"] = "graphify_output_escaped"
            result["reasons"] = [f"graph output not under run output dir: {graph_output}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if under(graph_output, vault) or under(graph_output, current_dir):
            result["status"] = "graphify_output_forbidden_path"
            result["reasons"] = [f"graph output resolves inside vault/current: {graph_output}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        node_count, edge_count = graph_counts(graph_output)
        result["graph_summary"] = {
            "graph_size_bytes": graph_output.stat().st_size,
            "node_count": node_count,
            "edge_count": edge_count,
            "semantic_warnings": semantic_warnings,
        }
        status, reasons = semantic_failure_status(
            node_count=node_count,
            edge_count=edge_count,
            warnings=semantic_warnings,
            openai_importable=backend_doctor.get("openai_importable_in_graphify_python"),
        )
        if status is not None:
            result["ok"] = False
            result["status"] = status
            result["reasons"] = reasons
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        source_errors = validate_synthetic_graph_sources(graph_output, corpus, run_root, vault, current_dir)
        if source_errors:
            result["status"] = "graphify_output_source_policy_failed"
            result["reasons"] = source_errors
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(final_report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        ok_proof, proof_reasons, proof_facts = build_synthetic_proof(
            corpus=corpus,
            run_root=run_root,
            output=output,
            proof=proof,
            graph=graph_output,
            command=command,
            stdout_log=extract_stdout,
            stderr_log=extract_stderr,
            graphify_version=graphify_version,
            rollback_path="/home/jeremy/.local/bin/graphify-slice2h-backups/20260605T013346Z/rollback.sh",
            promotion_status="run_validated_not_promoted",
            authority_model="real vault sidecar-staged controlled rebuild run; not promoted",
            source_of_truth=f"real vault read-only source: {vault}; staged corpus: {corpus}",
            generated_artifact_policy="run artifacts only under sidecar/runs; never current during Slice 2H",
            trust_state="run_validated_not_promoted",
        )
        result["run_proof_validation"] = {
            "ok": ok_proof,
            "reasons": proof_reasons,
            "facts": proof_facts,
        }
        result["created_files"] = [
            str(path)
            for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
            if path.is_file()
        ]
        result["ok"] = ok_proof
        result["status"] = "staged_rebuild_run_validated_not_promoted" if ok_proof else "run_proof_validation_failed"
        if not ok_proof:
            result["reasons"] = proof_reasons
        update_input_corpus_write_report(result, corpus, corpus_before_graphify)
        write_json(final_report_path, result)
        result["created_files"] = [
            str(path)
            for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
            if path.is_file()
        ]
        update_input_corpus_write_report(result, corpus, corpus_before_graphify)
        write_json(final_report_path, result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if ok_proof else 1

    if args.synthetic_run:
        run_id = args.run_id or utc_run_id("slice2e" if args.require_nonempty else "slice2c")
        run_root = resolved(sidecar / "preflight" / run_id)
        corpus = run_root / "corpus"
        output = run_root / "output"
        logs = run_root / "logs"
        proof = run_root / "proof"
        report_path = run_root / "report.json"
        result: dict[str, Any] = {
            "ok": False,
            "status": "started",
            "run_id": run_id,
            "run_root": str(run_root),
            "corpus_path": str(corpus),
            "output_path": str(output),
            "logs_path": str(logs),
            "proof_path": str(proof),
            "real_vault_path": str(vault),
            "current_dir": str(current_dir),
            "current_graph": str(graph),
            "forbidden_commands": list(FORBIDDEN_COMMAND_FRAGMENTS),
            "require_nonempty": bool(args.require_nonempty),
        }

        path_ok, path_errors, path_checks = synthetic_path_preflight(
            run_root=run_root,
            corpus=corpus,
            output=output,
            logs=logs,
            proof=proof,
            vault=vault,
            sidecar=sidecar,
            current_dir=current_dir,
        )
        result["path_checks"] = path_checks
        if not path_ok:
            result["status"] = "blocked_by_path_policy"
            result["reasons"] = path_errors
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        run_root.mkdir(parents=True, exist_ok=False)
        output.mkdir(parents=True, exist_ok=True)
        logs.mkdir(parents=True, exist_ok=True)
        proof.mkdir(parents=True, exist_ok=True)
        (run_root / "home").mkdir(parents=True, exist_ok=True)
        (run_root / "xdg-config").mkdir(parents=True, exist_ok=True)
        (run_root / "xdg-cache").mkdir(parents=True, exist_ok=True)
        write_synthetic_corpus(corpus, require_nonempty=args.require_nonempty)
        corpus_before_graphify = file_snapshot(corpus)
        update_input_corpus_write_report(result, corpus, corpus_before_graphify)

        graphify_path = graphify_executable_path()
        if not graphify_path:
            result["status"] = "blocked_by_graphify_executable"
            result["reasons"] = ["canonical graphify executable missing or not executable"]
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        preflight_env = graphify_runtime_env()
        preflight_env.update(
            {
                "HOME": str(run_root / "home"),
                "XDG_CONFIG_HOME": str(run_root / "xdg-config"),
                "XDG_CACHE_HOME": str(run_root / "xdg-cache"),
                "GRAPHIFY_HOME": str(run_root / "graphify-home"),
            }
        )

        version_stdout = logs / "graphify-version.stdout.log"
        version_stderr = logs / "graphify-version.stderr.log"
        help_stdout = logs / "graphify-help.stdout.log"
        help_stderr = logs / "graphify-help.stderr.log"
        extract_help_stdout = logs / "graphify-extract-help.stdout.log"
        extract_help_stderr = logs / "graphify-extract-help.stderr.log"

        version_proc = run_logged(
            [graphify_path, "--version"],
            stdout_path=version_stdout,
            stderr_path=version_stderr,
            env=preflight_env,
            timeout=args.timeout,
        )
        help_proc = run_logged(
            [graphify_path, "--help"],
            stdout_path=help_stdout,
            stderr_path=help_stderr,
            env=preflight_env,
            timeout=args.timeout,
        )
        extract_help_proc = run_logged(
            [graphify_path, "extract", "--help"],
            stdout_path=extract_help_stdout,
            stderr_path=extract_help_stderr,
            env=preflight_env,
            timeout=args.timeout,
        )
        graphify_version = version_stdout.read_text(encoding="utf-8", errors="replace").strip()
        help_text = help_stdout.read_text(encoding="utf-8", errors="replace")
        result["graphify_help"] = {
            "version_exit_code": version_proc.returncode,
            "help_exit_code": help_proc.returncode,
            "extract_help_exit_code": extract_help_proc.returncode,
            "version_stdout_log": str(version_stdout),
            "help_stdout_log": str(help_stdout),
            "extract_help_stdout_log": str(extract_help_stdout),
            "version": graphify_version,
            "extract_help_note": extract_help_stdout.read_text(encoding="utf-8", errors="replace").strip(),
        }
        if version_proc.returncode != 0 or help_proc.returncode != 0:
            result["status"] = "blocked_by_graphify_help"
            result["reasons"] = ["graphify --version or graphify --help failed"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if "extract <path>" not in help_text or "--out DIR" not in help_text or "writes <DIR>/graphify-out/" not in help_text:
            result["status"] = "blocked_by_graphify_output_help"
            result["reasons"] = ["graphify help does not prove extract --out writes under <DIR>/graphify-out/"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        backend = args.backend
        provider_keys = provider_key_presence(preflight_env)
        backend_selection = "auto"
        if backend:
            backend_selection = backend
        elif args.require_nonempty:
            backend = "ollama"
            backend_selection = "ollama_explicit_for_slice2d"
        elif not any(provider_keys.values()):
            backend = "ollama"
            backend_selection = "ollama_no_provider_key_env"
        backend_doctor = backend_doctor_payload(preflight_env, backend_override=backend)
        result["backend_doctor"] = backend_doctor

        command = [
            graphify_path,
            "extract",
            str(corpus),
            "--out",
            str(output),
            "--no-cluster",
            "--max-workers",
            "1",
            "--max-concurrency",
            "1",
            "--api-timeout",
            str(args.api_timeout),
        ]
        if backend:
            command.extend(["--backend", backend])
        command_ok, forbidden_hits = command_policy_ok(command)
        arg_errors = command_argument_path_errors(
            command,
            run_root=run_root,
            corpus=corpus,
            output=output,
            vault=vault,
            current_dir=current_dir,
        )
        result["graphify_command"] = shell_command(command)
        result["graphify_command_policy"] = {
            "backend_selection": backend_selection,
            "provider_key_env_present": provider_keys,
            "backend_key_env_present": backend_key_presence(preflight_env),
            "forbidden_fragment_hits": forbidden_hits,
            "argument_path_errors": arg_errors,
            "input_corpus_under_synthetic_run_root": under(corpus, run_root),
            "output_under_synthetic_run_root": under(output, run_root),
            "output_outside_real_vault": not under(output, vault),
            "output_outside_current": not under(output, current_dir),
        }
        if not command_ok or arg_errors:
            result["status"] = "blocked_by_command_policy"
            result["reasons"] = forbidden_hits + arg_errors
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        if args.require_nonempty and backend == "ollama" and backend_doctor.get("openai_importable_in_graphify_python") is False:
            result["status"] = "backend_dependency_missing"
            result["reasons"] = ["openai package is not importable by Graphify Python"]
            result["safe_next_command"] = backend_doctor.get("safe_next_command_if_dependency_missing")
            result["created_files"] = [
                str(path)
                for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
                if path.is_file()
            ]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            result["created_files"] = [
                str(path)
                for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
                if path.is_file()
            ]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        extract_stdout = logs / "graphify-extract.stdout.log"
        extract_stderr = logs / "graphify-extract.stderr.log"
        try:
            extract_proc = run_logged(
                command,
                stdout_path=extract_stdout,
                stderr_path=extract_stderr,
                env=preflight_env,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            result["status"] = "graphify_extract_timeout"
            result["reasons"] = [f"graphify extract timed out after {exc.timeout} seconds"]
            result["extract_stdout_log"] = str(extract_stdout)
            result["extract_stderr_log"] = str(extract_stderr)
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        result["graphify_extract"] = {
            "exit_code": extract_proc.returncode,
            "stdout_log": str(extract_stdout),
            "stderr_log": str(extract_stderr),
        }
        graph_output = find_graph_output(output)
        result["graph_output_path"] = str(graph_output) if graph_output else None
        if graph_output is None:
            stdout_text = extract_stdout.read_text(encoding="utf-8", errors="replace")
            stderr_text = extract_stderr.read_text(encoding="utf-8", errors="replace")
            semantic_warnings = semantic_warning_lines(stdout_text, stderr_text)
            lowered_warnings = "\n".join(semantic_warnings).lower()
            result["semantic_warnings"] = semantic_warnings
            if args.require_nonempty and semantic_warnings:
                result["status"] = "semantic_chunk_failure"
                result["reasons"] = [
                    "semantic chunk failure detected before graph output",
                    "no synthetic graph.json was produced under output/",
                ]
                if "model" in lowered_warnings and "not found" in lowered_warnings:
                    result["reasons"].append("ollama model missing for selected backend")
            else:
                result["status"] = "graphify_extract_produced_no_graph"
                result["reasons"] = ["no synthetic graph.json was produced under output/"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if extract_proc.returncode != 0:
            result["status"] = "graphify_extract_failed"
            result["reasons"] = [f"graphify extract exited {extract_proc.returncode}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if not under(graph_output, output):
            result["status"] = "graphify_output_escaped"
            result["reasons"] = [f"synthetic graph output not under synthetic output dir: {graph_output}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1
        if under(graph_output, vault) or under(graph_output, current_dir):
            result["status"] = "graphify_output_forbidden_path"
            result["reasons"] = [f"synthetic graph output resolves inside vault/current: {graph_output}"]
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        node_count, edge_count = graph_counts(graph_output)
        stderr_text = extract_stderr.read_text(encoding="utf-8", errors="replace")
        stdout_text = extract_stdout.read_text(encoding="utf-8", errors="replace")
        semantic_warnings = semantic_warning_lines(stdout_text, stderr_text)
        if (node_count == 0 and edge_count == 0):
            semantic_quality = "unproven_empty_graph"
        elif semantic_warnings:
            semantic_quality = "nonempty_synthetic_graph_with_warnings"
        else:
            semantic_quality = "nonempty_synthetic_graph"
        result["graph_summary"] = {
            "graph_size_bytes": graph_output.stat().st_size,
            "node_count": node_count,
            "edge_count": edge_count,
            "semantic_quality": semantic_quality,
            "semantic_warnings": semantic_warnings,
        }

        if args.require_nonempty:
            status, reasons = semantic_failure_status(
                node_count=node_count,
                edge_count=edge_count,
                warnings=semantic_warnings,
                openai_importable=backend_doctor.get("openai_importable_in_graphify_python"),
            )
            if status is not None:
                result["ok"] = False
                result["status"] = status
                result["reasons"] = reasons
                result["created_files"] = [
                    str(path)
                    for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
                    if path.is_file()
                ]
                update_input_corpus_write_report(result, corpus, corpus_before_graphify)
                write_json(report_path, result)
                print(json.dumps(result, indent=2, sort_keys=True))
                return 1

        source_errors = validate_synthetic_graph_sources(graph_output, corpus, run_root, vault, current_dir)
        if source_errors:
            result["status"] = "graphify_output_source_policy_failed"
            result["reasons"] = source_errors
            update_input_corpus_write_report(result, corpus, corpus_before_graphify)
            write_json(report_path, result)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 1

        ok_proof, proof_reasons, proof_facts = build_synthetic_proof(
            corpus=corpus,
            run_root=run_root,
            output=output,
            proof=proof,
            graph=graph_output,
            command=command,
            stdout_log=extract_stdout,
            stderr_log=extract_stderr,
            graphify_version=graphify_version,
            rollback_path="/home/jeremy/.local/bin/graphify-slice2d-backups/20260604T085827Z/rollback.sh"
            if args.require_nonempty
            else "/home/jeremy/.local/bin/graphify-slice2c-backups/20260604T081800Z/rollback.sh",
        )
        result["synthetic_proof_validation"] = {
            "ok": ok_proof,
            "reasons": proof_reasons,
            "facts": proof_facts,
        }
        result["created_files"] = [
            str(path)
            for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
            if path.is_file()
        ]
        result["ok"] = ok_proof
        result["status"] = "synthetic_probe_passed" if ok_proof else "synthetic_proof_validation_failed"
        if not ok_proof:
            result["reasons"] = proof_reasons
        update_input_corpus_write_report(result, corpus, corpus_before_graphify)
        write_json(report_path, result)
        result["created_files"] = [
            str(path)
            for path in sorted(run_root.rglob("*"), key=lambda item: item.as_posix())
            if path.is_file()
        ]
        update_input_corpus_write_report(result, corpus, corpus_before_graphify)
        write_json(report_path, result)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if ok_proof else 1

    synthetic_root = sidecar / "preflight" / "slice2a-synthetic"
    synthetic_output = synthetic_root / "out"
    payload = {
        "ok": True,
        "status": "not_run",
        "reason": "Slice 2A forbids real Graphify extract/update/watch/install/promote",
        "graphify_execution": "not_run_by_policy",
        "synthetic_corpus_path": str(synthetic_root / "corpus"),
        "synthetic_output_path": str(synthetic_output),
        "path_proof": path_context(
            vault=vault,
            sidecar=sidecar,
            graph=graph,
            output_dir=output_dir,
        ),
        "synthetic_paths_outside_vault": not under(synthetic_root, vault)
        and not under(synthetic_output, vault),
    }
    payload["ok"] = bool(payload["path_proof"]["ok"] and payload["synthetic_paths_outside_vault"])
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0 if payload["ok"] else 1


def cmd_source_provenance(args: argparse.Namespace) -> int:
    payload = {
        "canonical_source_tracked": CANONICAL_SOURCE_TRACKED,
        "source_path": str(Path(__file__).resolve()),
        "source_relpath": CANONICAL_SOURCE_RELPATH,
        "install_target": INSTALL_TARGET,
        "active_command": INSTALL_TARGET,
        "provenance_model": "tracked-non-live-source-with-explicit-install-step",
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for key in sorted(payload):
            print(f"{key}={payload[key]}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Graphify retrieval authority firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor")
    doctor.add_argument("--quiet", action="store_true")
    doctor.add_argument("--json", action="store_true")
    doctor.add_argument("--proof-dir")
    doctor.set_defaults(func=cmd_doctor)

    validate = sub.add_parser("validate-proof")
    validate.add_argument("--json", action="store_true")
    validate.add_argument("--proof-dir", required=True)
    validate.set_defaults(func=cmd_validate_proof)

    query = sub.add_parser("query")
    query.add_argument("--budget", default=2000, type=int)
    query.add_argument("--timeout", default=60, type=int)
    query.add_argument("--require-authoritative", action="store_true")
    query.add_argument("query", nargs=argparse.REMAINDER)
    query.set_defaults(func=cmd_query)

    source_provenance = sub.add_parser("source-provenance")
    source_provenance.add_argument("--json", action="store_true")
    source_provenance.set_defaults(func=cmd_source_provenance)

    scan = sub.add_parser("scan")
    scan.add_argument("--json", action="store_true", help="compatibility no-op; JSON is always emitted")
    scan.add_argument("--summary", action="store_true")
    scan.add_argument("--vault")
    scan.add_argument("--sidecar-root")
    scan.add_argument("--graph-path")
    scan.add_argument("--proof-dir")
    scan.add_argument("--classify-path", action="append", default=[])
    scan.set_defaults(func=cmd_scan)

    backend_doctor = sub.add_parser("backend-doctor")
    backend_doctor.add_argument("--json", action="store_true")
    backend_doctor.set_defaults(func=cmd_backend_doctor)

    preflight = sub.add_parser("preflight-rebuild")
    preflight.add_argument("--json", action="store_true", help="compatibility no-op; JSON is always emitted")
    preflight.add_argument("--vault")
    preflight.add_argument("--sidecar-root")
    preflight.add_argument("--graph-path")
    preflight.add_argument("--proof-dir")
    preflight.add_argument("--synthetic-run", action="store_true")
    preflight.add_argument("--staged-run", action="store_true")
    preflight.add_argument("--run-id")
    preflight.add_argument("--backend")
    preflight.add_argument("--model")
    preflight.add_argument("--require-nonempty", action="store_true")
    preflight.add_argument("--timeout", type=int, default=300)
    preflight.add_argument("--api-timeout", type=int, default=60)
    preflight.set_defaults(func=cmd_preflight_rebuild)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
