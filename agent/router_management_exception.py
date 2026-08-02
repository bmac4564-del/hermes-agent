"""Fail-closed Router v2 management break-glass advisory authority.

This module is deliberately separate from Router Stable's normal preacceptance
lane.  It can waive only independent review and acceptance for one signed,
time-bounded advisory session.  It never creates acceptance, conjunction,
promotion, transaction-nonce, or P-series authority.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

MAX_DURATION_SECONDS = 900
MAX_SESSIONS = 1
MAX_TURNS = 3
EXCEPTION_SCHEMA = "router-management-break-glass-exception-v1"
SIGNATURE_NAMESPACE = "router-management-break-glass-v1"
SEALED_PACKET_SCHEMA = "router-real-final-blocker-seal-v1"
SEALED_PACKET_CLASSIFICATION = "SEALED_REAL_NON_ACCEPTING_REVIEW_BLOCKER"
SEALED_PACKET_PASS = "PASS_SEALED_REAL_NON_ACCEPTING_REVIEW_BLOCKER"
AUTHORITY_PASS = "PASS_MANAGEMENT_BREAK_GLASS_ADVISORY_AUTHORIZED"
NONCE_SCHEMA = "router-management-break-glass-nonce-v1"
MONITOR_ARMED = "ARMED_MANAGEMENT_BREAK_GLASS_ROLLBACK"
ROLLBACK_PROOF_PASS = "PASS_SANDBOX_ACTIVATION_AUTOMATIC_ROLLBACK"
SCANNER_PASS = "PASS_APPROVED_CANDIDATE_SCAN_BOUND_TO_ADJUDICATION"
ADJUDICATION_PASS = "PASS_CANDIDATE_SCAN_ADJUDICATED"
PINNED_SEALED_PACKET_MANIFEST_SHA256 = "26b9208e9ab8d4acbe21842d09b8cdc740021a4288aae1f6cdae089ef3f55e82"
PINNED_SEALED_PACKET_PAYLOAD_ROOT_SHA256 = "d61054ca4f9b8965ac23306a582b93630ee1a517fe4963ec0596a14f00303d95"
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_GIT_OID_RE = re.compile(r"^[0-9a-f]{40,64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

MANAGEMENT_CONFIG_KEYS = frozenset(
    {
        "enabled",
        "exception_path",
        "exception_sha256",
        "signature_path",
        "principal",
        "allowed_signers_path",
        "allowed_signers_sha256",
        "nonce_store",
        "nonce",
        "created_at",
        "expires_at",
        "max_duration_seconds",
        "max_sessions",
        "max_turns",
        "allowed_mode",
        "allowed_session_ids",
        "sealed_packet_root",
        "sealed_packet_verifier_sha256",
        "sealed_packet_manifest_sha256",
        "sealed_packet_payload_root_sha256",
        "candidate_manifest_path",
        "candidate_manifest_sha256",
        "candidate_root_sha256",
        "candidate_commit",
        "candidate_tree",
        "scanner_receipt_path",
        "scanner_receipt_sha256",
        "scanner_adjudication_path",
        "scanner_adjudication_sha256",
        "rollback_controller_path",
        "rollback_controller_sha256",
        "sandbox_rollback_receipt_path",
        "sandbox_rollback_receipt_sha256",
        "live_prestate_path",
        "live_prestate_sha256",
        "current_live_prestate_path",
        "monitor_status_path",
        "monitor_status_sha256",
    }
)

EXCEPTION_DOCUMENT_KEYS = frozenset(
    {
        "schema_version",
        "authorization_kind",
        "principal",
        "signature_namespace",
        "exception_path",
        "signature_path",
        "allowed_signers_path",
        "allowed_signers_sha256",
        "independent_review_waived",
        "acceptance_waived",
        "acceptance_event",
        "p_series_eligible",
        "promotion_authorized",
        "transaction_nonce_consumed",
        "mode",
        "created_at",
        "expires_at",
        "max_duration_seconds",
        "max_sessions",
        "max_turns",
        "allowed_session_ids",
        "nonce_store_path",
        "nonce",
        "policy_sha256",
        "control_plane_root",
        "control_plane_manifest_sha256",
        "control_plane_seal_sha256",
        "control_plane_verifier_sha256",
        "authority_gate_sha256",
        "guarded_launcher_sha256",
        "activation_workspace",
        "candidate_manifest_path",
        "candidate_manifest_sha256",
        "candidate_root_sha256",
        "candidate_commit",
        "candidate_tree",
        "sealed_packet_root",
        "sealed_packet_manifest_sha256",
        "sealed_packet_payload_root_sha256",
        "sealed_packet_verifier_sha256",
        "scanner_receipt_path",
        "scanner_receipt_sha256",
        "scanner_adjudication_path",
        "scanner_adjudication_sha256",
        "rollback_controller_path",
        "rollback_controller_sha256",
        "sandbox_rollback_receipt_path",
        "sandbox_rollback_receipt_sha256",
        "live_prestate_path",
        "current_live_prestate_path",
        "live_prestate_sha256",
        "monitor_status_path",
        "monitor_status_sha256",
    }
)


class ManagementExceptionConfigError(RuntimeError):
    """The explicit management-exception config is malformed."""


class ManagementExceptionError(RuntimeError):
    """Break-glass advisory authority was not proven."""


@dataclass(frozen=True)
class ManagementRuntimeToken:
    exception_path: str
    exception_sha256: str
    signature_path: str
    allowed_signers_path: str
    allowed_signers_sha256: str
    principal: str
    nonce: str
    nonce_path: str
    request_fingerprint: str
    session_id: str
    turn_id: str
    expires_at: str
    max_turns: int
    candidate_manifest_path: str
    candidate_manifest_sha256: str
    candidate_root_sha256: str
    candidate_commit: str
    candidate_tree: str
    scanner_receipt_path: str
    scanner_receipt_sha256: str
    scanner_adjudication_path: str
    scanner_adjudication_sha256: str
    sandbox_rollback_receipt_path: str
    sandbox_rollback_receipt_sha256: str
    current_live_prestate_path: str
    live_prestate_sha256: str
    monitor_status_path: str
    monitor_status_sha256: str
    rollback_controller_path: str
    rollback_controller_sha256: str
    sealed_packet_root: str
    sealed_packet_verifier_sha256: str
    sealed_packet_manifest_sha256: str
    sealed_packet_payload_root_sha256: str


def authority_decision() -> dict[str, Any]:
    """Return the only authority classification this lane can emit."""
    return {
        "status": AUTHORITY_PASS,
        "management_exception": True,
        "independent_review_waived": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "mode": "advisory",
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_sha(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def _require_sha(value: Any, label: str) -> str:
    text = str(value or "").strip().lower()
    if not _SHA256_RE.fullmatch(text):
        raise ManagementExceptionConfigError(f"{label} must be exactly 64 lowercase hex characters")
    return text


def _require_plain_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ManagementExceptionConfigError(f"{label} must be an integer")
    return value


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ManagementExceptionConfigError(f"{label} must be a non-empty UTC timestamp")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ManagementExceptionConfigError(f"{label} is malformed") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ManagementExceptionConfigError(f"{label} must have an explicit UTC offset")
    return parsed.astimezone(timezone.utc)


def normalize_management_exception(value: Any, *, mode: str) -> dict[str, Any]:
    """Strictly normalize the nested opt-in without touching the filesystem."""
    if not isinstance(value, Mapping):
        raise ManagementExceptionConfigError("agent.router_stable.management_exception must be a mapping")
    extras = set(value) - MANAGEMENT_CONFIG_KEYS
    missing = MANAGEMENT_CONFIG_KEYS - set(value)
    if extras:
        raise ManagementExceptionConfigError(f"unknown management_exception keys: {sorted(extras)}")
    if missing:
        raise ManagementExceptionConfigError(f"missing management_exception keys: {sorted(missing)}")
    if value.get("enabled") is not True:
        raise ManagementExceptionConfigError("management_exception.enabled must be exactly true")
    if mode != "advisory":
        raise ManagementExceptionConfigError("management exception is valid only when Router mode is advisory")

    result: dict[str, Any] = {}
    for key in MANAGEMENT_CONFIG_KEYS:
        if key == "enabled":
            result[key] = True
        elif key == "allowed_session_ids":
            raw = value[key]
            if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
                raise ManagementExceptionConfigError("allowed_session_ids must be a list of strings")
            result[key] = list(raw)
        elif key in {"max_duration_seconds", "max_sessions", "max_turns"}:
            result[key] = _require_plain_int(value[key], f"management_exception.{key}")
        else:
            if not isinstance(value[key], str) or not value[key].strip():
                raise ManagementExceptionConfigError(f"management_exception.{key} must be a non-empty string")
            result[key] = value[key].strip()

    for key in MANAGEMENT_CONFIG_KEYS:
        if key.endswith("_sha256"):
            result[key] = _require_sha(result[key], f"management_exception.{key}")
    for key in ("candidate_commit", "candidate_tree"):
        if not _GIT_OID_RE.fullmatch(result[key]):
            raise ManagementExceptionConfigError(
                f"management_exception.{key} must be a lowercase Git object ID"
            )
    if result["principal"] == "*" or any(ch.isspace() for ch in result["principal"]):
        raise ManagementExceptionConfigError("management_exception.principal must be one exact principal")
    if not _NONCE_RE.fullmatch(result["nonce"]):
        raise ManagementExceptionConfigError("management_exception.nonce must be 32-128 URL-safe characters")
    if result["allowed_mode"] != "advisory":
        raise ManagementExceptionConfigError("management_exception.allowed_mode must be advisory")
    if result["sealed_packet_manifest_sha256"] != PINNED_SEALED_PACKET_MANIFEST_SHA256:
        raise ManagementExceptionConfigError("management exception does not bind the exact sealed packet manifest")
    if result["sealed_packet_payload_root_sha256"] != PINNED_SEALED_PACKET_PAYLOAD_ROOT_SHA256:
        raise ManagementExceptionConfigError("management exception does not bind the exact sealed packet payload root")
    if result["max_duration_seconds"] < 1 or result["max_duration_seconds"] > MAX_DURATION_SECONDS:
        raise ManagementExceptionConfigError("management exception duration must be between 1 and 900 seconds")
    if result["max_sessions"] != MAX_SESSIONS:
        raise ManagementExceptionConfigError("management exception must allow exactly one session")
    if result["max_turns"] < 1 or result["max_turns"] > MAX_TURNS:
        raise ManagementExceptionConfigError("management exception may allow no more than three turns")
    if len(result["allowed_session_ids"]) != 1 or not result["allowed_session_ids"][0]:
        raise ManagementExceptionConfigError("management exception must name one exact session ID")
    created = _parse_time(result["created_at"], "management_exception.created_at")
    expires = _parse_time(result["expires_at"], "management_exception.expires_at")
    interval = (expires - created).total_seconds()
    if interval <= 0 or interval > result["max_duration_seconds"] or interval > MAX_DURATION_SECONDS:
        raise ManagementExceptionConfigError("management exception authorization interval is invalid or overlong")
    return result


def _assert_no_symlink_components(path: Path) -> None:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise ManagementExceptionError(f"authority path is unavailable: {current}") from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ManagementExceptionError(f"symlink component refused: {current}")


def _absolute_file(value: Any, label: str, *, readonly: bool = True, stable_parent: bool = False) -> Path:
    raw = Path(str(value or ""))
    if not raw.is_absolute():
        raise ManagementExceptionError(f"{label} must be an absolute path")
    _assert_no_symlink_components(raw)
    path = raw.resolve(strict=True)
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ManagementExceptionError(f"{label} is not a regular file: {path}")
    if readonly and stat.S_IMODE(metadata.st_mode) & 0o222:
        raise ManagementExceptionError(f"{label} must be read-only: {path}")
    if stable_parent and stat.S_IMODE(path.parent.stat().st_mode) & 0o222:
        raise ManagementExceptionError(f"{label} parent must be non-writable: {path.parent}")
    return path


def _absolute_directory(value: Any, label: str, *, readonly: bool = False) -> Path:
    raw = Path(str(value or ""))
    if not raw.is_absolute():
        raise ManagementExceptionError(f"{label} must be an absolute path")
    _assert_no_symlink_components(raw)
    path = raw.resolve(strict=True)
    if not path.is_dir():
        raise ManagementExceptionError(f"{label} is not a directory: {path}")
    if readonly and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise ManagementExceptionError(f"{label} must be read-only: {path}")
    return path


def _require_external(path: Path, roots: tuple[Path, ...], label: str) -> None:
    for root in roots:
        try:
            path.relative_to(root)
        except ValueError:
            continue
        raise ManagementExceptionError(f"{label} must be external to {root}")


def _require_hash(path: Path, expected: str, label: str) -> None:
    actual = _sha256(path)
    if actual != expected:
        raise ManagementExceptionError(f"{label} hash mismatch: expected {expected}, got {actual}")


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ManagementExceptionError(f"cannot parse {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise ManagementExceptionError(f"{label} must be a JSON object")
    return value


def _identity(path: Path) -> tuple[int, int, int, int, int, str]:
    metadata = path.lstat()
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        stat.S_IMODE(metadata.st_mode),
        _sha256(path),
    )


def _sanitized_env() -> dict[str, str]:
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }


def _verify_signature(document: Path, signature: Path, signers: Path, principal: str) -> None:
    try:
        result = subprocess.run(
            [
                "/usr/bin/ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(signers),
                "-I",
                principal,
                "-n",
                SIGNATURE_NAMESPACE,
                "-s",
                str(signature),
            ],
            input=document.read_bytes(),
            capture_output=True,
            env=_sanitized_env(),
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ManagementExceptionError(f"management exception signature verifier failed: {exc}") from exc
    if result.returncode != 0:
        raise ManagementExceptionError("management exception signature verification failed")


def _validate_document(config: Mapping[str, Any], document: Mapping[str, Any]) -> None:
    extras = set(document) - EXCEPTION_DOCUMENT_KEYS
    missing = EXCEPTION_DOCUMENT_KEYS - set(document)
    if extras or missing:
        raise ManagementExceptionError(
            f"management exception document key set mismatch: unknown={sorted(extras)} missing={sorted(missing)}"
        )
    required_exact = {
        "schema_version": EXCEPTION_SCHEMA,
        "authorization_kind": "management_exception",
        "principal": config["principal"],
        "signature_namespace": SIGNATURE_NAMESPACE,
        "exception_path": config["exception_path"],
        "signature_path": config["signature_path"],
        "allowed_signers_path": config["allowed_signers_path"],
        "allowed_signers_sha256": config["allowed_signers_sha256"],
        "independent_review_waived": True,
        "acceptance_waived": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "transaction_nonce_consumed": False,
        "mode": "advisory",
        "created_at": config["created_at"],
        "expires_at": config["expires_at"],
        "max_duration_seconds": config["max_duration_seconds"],
        "max_sessions": 1,
        "max_turns": config["max_turns"],
        "allowed_session_ids": config["allowed_session_ids"],
        "nonce_store_path": config["nonce_store"],
        "nonce": config["nonce"],
        "control_plane_root": config["control_plane_root"],
        "control_plane_manifest_sha256": config["control_plane_manifest_sha256"],
        "control_plane_seal_sha256": config["control_plane_seal_sha256"],
        "control_plane_verifier_sha256": config["control_plane_verifier_sha256"],
        "authority_gate_sha256": config["authority_gate_sha256"],
        "guarded_launcher_sha256": config["guarded_launcher_sha256"],
        "activation_workspace": config["activation_workspace"],
        "policy_sha256": config["policy_sha256"],
        "candidate_manifest_path": config["candidate_manifest_path"],
        "candidate_manifest_sha256": config["candidate_manifest_sha256"],
        "candidate_root_sha256": config["candidate_root_sha256"],
        "candidate_commit": config["candidate_commit"],
        "candidate_tree": config["candidate_tree"],
        "sealed_packet_root": config["sealed_packet_root"],
        "sealed_packet_manifest_sha256": config["sealed_packet_manifest_sha256"],
        "sealed_packet_payload_root_sha256": config["sealed_packet_payload_root_sha256"],
        "sealed_packet_verifier_sha256": config["sealed_packet_verifier_sha256"],
        "scanner_receipt_path": config["scanner_receipt_path"],
        "scanner_receipt_sha256": config["scanner_receipt_sha256"],
        "scanner_adjudication_path": config["scanner_adjudication_path"],
        "scanner_adjudication_sha256": config["scanner_adjudication_sha256"],
        "rollback_controller_path": config["rollback_controller_path"],
        "rollback_controller_sha256": config["rollback_controller_sha256"],
        "sandbox_rollback_receipt_path": config["sandbox_rollback_receipt_path"],
        "sandbox_rollback_receipt_sha256": config["sandbox_rollback_receipt_sha256"],
        "live_prestate_path": config["live_prestate_path"],
        "current_live_prestate_path": config["current_live_prestate_path"],
        "live_prestate_sha256": config["live_prestate_sha256"],
        "monitor_status_path": config["monitor_status_path"],
        "monitor_status_sha256": config["monitor_status_sha256"],
    }
    for key, expected in required_exact.items():
        if document.get(key) != expected:
            raise ManagementExceptionError(f"management exception document binding mismatch: {key}")


def _run_json(command: list[str], cwd: Path, label: str) -> dict[str, Any]:
    try:
        result = subprocess.run(
            command,
            cwd=str(cwd),
            env=_sanitized_env(),
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ManagementExceptionError(f"{label} could not execute: {exc}") from exc
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0 or not lines:
        detail = (result.stderr or result.stdout).strip()[-1000:]
        raise ManagementExceptionError(f"{label} failed closed: {detail}")
    try:
        value = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise ManagementExceptionError(f"{label} emitted non-JSON output") from exc
    if not isinstance(value, dict):
        raise ManagementExceptionError(f"{label} output must be a JSON object")
    return value


def _run_git(repo_root: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(repo_root), *args],
            env=_sanitized_env(),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ManagementExceptionError(f"candidate Git identity check failed: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-1000:]
        raise ManagementExceptionError(f"candidate Git identity check failed closed: {detail}")
    return result.stdout.strip()


def _validate_candidate_manifest_identity(path: Path, config: Mapping[str, Any]) -> None:
    manifest = _load_json(path, "candidate manifest")
    expected = {
        "schema_version": "router-v2-candidate-manifest-v1",
        "candidate_commit": config["candidate_commit"],
        "candidate_tree": config["candidate_tree"],
        "candidate_root_sha256": config["candidate_root_sha256"],
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise ManagementExceptionError(f"candidate manifest identity mismatch: {key}")
    if not isinstance(manifest.get("files"), list) or not manifest["files"]:
        raise ManagementExceptionError("candidate manifest must bind a non-empty file set")


def _verify_clean_candidate_git(
    repo_root: Path,
    *,
    expected_commit: str,
    expected_tree: str,
) -> None:
    commit = _run_git(repo_root, "rev-parse", "--verify", "HEAD")
    tree = _run_git(repo_root, "rev-parse", "--verify", "HEAD^{tree}")
    if not _GIT_OID_RE.fullmatch(commit) or not _GIT_OID_RE.fullmatch(tree):
        raise ManagementExceptionError("candidate Git identity is malformed")
    if commit != expected_commit:
        raise ManagementExceptionError("candidate Git commit mismatch")
    if tree != expected_tree:
        raise ManagementExceptionError("candidate Git tree mismatch")
    if _run_git(repo_root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise ManagementExceptionError("candidate release worktree is dirty")


def _verify_sealed_packet(config: Mapping[str, Any]) -> Path:
    root = _absolute_directory(config["sealed_packet_root"], "sealed_packet_root", readonly=True)
    manifest_path = _absolute_file(root / "MANIFEST.json", "sealed packet manifest")
    seal_path = _absolute_file(root / "PACKET_SEAL.json", "sealed packet seal")
    verifier = _absolute_file(root / "tools" / "verify_final_blocker.py", "sealed packet verifier")
    _require_hash(manifest_path, config["sealed_packet_manifest_sha256"], "sealed packet manifest")
    _require_hash(verifier, config["sealed_packet_verifier_sha256"], "sealed packet verifier")
    manifest = _load_json(manifest_path, "sealed packet manifest")
    seal = _load_json(seal_path, "sealed packet seal")
    if manifest.get("schema_version") != "router-real-final-blocker-manifest-v1":
        raise ManagementExceptionError("sealed packet manifest schema mismatch")
    expected_seal = {
        "schema_version": SEALED_PACKET_SCHEMA,
        "classification": SEALED_PACKET_CLASSIFICATION,
        "manifest_sha256": config["sealed_packet_manifest_sha256"],
        "payload_root_sha256": config["sealed_packet_payload_root_sha256"],
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "live_activation_authorized": False,
        "transaction_nonce_consumed": False,
        "review_verdict": "FAIL",
    }
    for key, expected in expected_seal.items():
        if seal.get(key) != expected:
            raise ManagementExceptionError(f"sealed packet invariant mismatch: {key}")
    before = {path: _identity(path) for path in (manifest_path, seal_path, verifier)}
    result = _run_json([sys.executable, "-I", "-B", str(verifier)], root, "sealed blocker verifier")
    if result.get("status") != SEALED_PACKET_PASS:
        raise ManagementExceptionError("sealed blocker verifier did not emit its exact PASS token")
    if result.get("manifest_sha256") != config["sealed_packet_manifest_sha256"]:
        raise ManagementExceptionError("sealed blocker verifier manifest mismatch")
    if result.get("payload_root_sha256") != config["sealed_packet_payload_root_sha256"]:
        raise ManagementExceptionError("sealed blocker verifier payload root mismatch")
    for path, identity in before.items():
        if _identity(path) != identity:
            raise ManagementExceptionError(f"sealed packet input changed during verification: {path}")
    return root


def _validate_scanner_evidence(config: Mapping[str, Any]) -> None:
    receipt_path = _absolute_file(config["scanner_receipt_path"], "scanner_receipt")
    adjudication_path = _absolute_file(config["scanner_adjudication_path"], "scanner_adjudication")
    _require_hash(receipt_path, config["scanner_receipt_sha256"], "scanner_receipt")
    _require_hash(adjudication_path, config["scanner_adjudication_sha256"], "scanner_adjudication")
    receipt = _load_json(receipt_path, "scanner receipt")
    adjudication = _load_json(adjudication_path, "scanner adjudication")
    required = {
        "status": SCANNER_PASS,
        "approved": True,
        "candidate_manifest_sha256": config["candidate_manifest_sha256"],
        "candidate_root_sha256": config["candidate_root_sha256"],
    }
    for key, expected in required.items():
        if receipt.get(key) != expected:
            raise ManagementExceptionError(f"scanner receipt invariant mismatch: {key}")
    finding_count = receipt.get("finding_count")
    fingerprints = receipt.get("finding_fingerprints")
    normalized_report_sha256 = receipt.get("normalized_report_sha256")
    if isinstance(finding_count, bool) or not isinstance(finding_count, int) or finding_count < 0:
        raise ManagementExceptionError("scanner receipt finding_count is invalid")
    if (
        not isinstance(fingerprints, list)
        or len(fingerprints) != finding_count
        or len(set(fingerprints)) != finding_count
        or any(not isinstance(value, str) or not _SHA256_RE.fullmatch(value) for value in fingerprints)
    ):
        raise ManagementExceptionError("scanner receipt finding fingerprints are invalid")
    if not isinstance(normalized_report_sha256, str) or not _SHA256_RE.fullmatch(
        normalized_report_sha256
    ):
        raise ManagementExceptionError("scanner receipt normalized report hash is invalid")
    required_adj = {
        "status": ADJUDICATION_PASS,
        "approved": True,
        "finding_count": finding_count,
        "finding_fingerprints": fingerprints,
        "normalized_report_sha256": normalized_report_sha256,
        "unresolved_findings": 0,
        "candidate_manifest_sha256": config["candidate_manifest_sha256"],
        "candidate_root_sha256": config["candidate_root_sha256"],
    }
    for key, expected in required_adj.items():
        if adjudication.get(key) != expected:
            raise ManagementExceptionError(f"scanner adjudication invariant mismatch: {key}")


def _validate_rollback(config: Mapping[str, Any]) -> None:
    controller = _absolute_file(config["rollback_controller_path"], "rollback_controller")
    receipt_path = _absolute_file(config["sandbox_rollback_receipt_path"], "sandbox_rollback_receipt")
    _require_hash(controller, config["rollback_controller_sha256"], "rollback_controller")
    _require_hash(receipt_path, config["sandbox_rollback_receipt_sha256"], "sandbox_rollback_receipt")
    receipt = _load_json(receipt_path, "sandbox rollback receipt")
    exact = {
        "status": ROLLBACK_PROOF_PASS,
        "rollback_controller_sha256": config["rollback_controller_sha256"],
        "automatic_rollback": True,
        "config_restored": True,
        "release_restored": True,
        "unit_restored": True,
        "stale_rollback_rejected": True,
        "live_unchanged": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    for key, expected in exact.items():
        if receipt.get(key) != expected:
            raise ManagementExceptionError(f"sandbox rollback receipt invariant mismatch: {key}")


def _validate_live_prestate(config: Mapping[str, Any]) -> None:
    expected = _absolute_file(config["live_prestate_path"], "live_prestate")
    current = _absolute_file(config["current_live_prestate_path"], "current_live_prestate")
    _require_hash(expected, config["live_prestate_sha256"], "live_prestate")
    _require_hash(current, config["live_prestate_sha256"], "current_live_prestate")
    data = _load_json(current, "current live prestate")
    if data.get("router_stable_mode") != "off" or data.get("live_checkout_clean") is not True:
        raise ManagementExceptionError("current live prestate is not clean with Router Stable off")


def _process_identity(pid: Any, label: str) -> tuple[str, str]:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        raise ManagementExceptionError(f"{label} PID is invalid")
    try:
        raw_stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        command = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError as exc:
        raise ManagementExceptionError(f"{label} process is not alive") from exc
    close = raw_stat.rfind(")")
    fields = raw_stat[close + 2 :].split() if close >= 0 else []
    if len(fields) <= 19 or not command:
        raise ManagementExceptionError(f"{label} process identity is malformed")
    return fields[19], hashlib.sha256(command).hexdigest()


def _validate_monitor(config: Mapping[str, Any], *, now: datetime | None = None) -> None:
    status_path = _absolute_file(config["monitor_status_path"], "monitor_status")
    _require_hash(status_path, config["monitor_status_sha256"], "monitor_status")
    status_data = _load_json(status_path, "monitor status")
    exact = {
        "status": MONITOR_ARMED,
        "monitor_alive": True,
        "timer_alive": True,
        "rollback_armed": True,
        "expires_at": config["expires_at"],
        "rollback_controller_sha256": config["rollback_controller_sha256"],
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    for key, expected in exact.items():
        if status_data.get(key) != expected:
            raise ManagementExceptionError(f"monitor/timer invariant mismatch: {key}")
    if status_data.get("monitor_pid") == status_data.get("timer_pid"):
        raise ManagementExceptionError("monitor and timer must be distinct processes")
    for role in ("monitor", "timer"):
        start_ticks, command_sha = _process_identity(
            status_data.get(f"{role}_pid"), role
        )
        if status_data.get(f"{role}_start_ticks") != start_ticks:
            raise ManagementExceptionError(f"{role} process start identity mismatch")
        if status_data.get(f"{role}_cmdline_sha256") != command_sha:
            raise ManagementExceptionError(f"{role} process command identity mismatch")
    current = now or datetime.now(timezone.utc)
    if current >= _parse_time(config["expires_at"], "management_exception.expires_at"):
        raise ManagementExceptionError("management exception expired")


def _secure_nonce_store(value: Any, roots: tuple[Path, ...]) -> Path:
    store = _absolute_directory(value, "nonce_store")
    _require_external(store, roots, "nonce_store")
    mode = stat.S_IMODE(store.stat().st_mode)
    if mode & 0o077:
        raise ManagementExceptionError("nonce_store must deny group/other access")
    if not mode & 0o200:
        raise ManagementExceptionError("nonce_store must be owner-writable")
    return store


def _atomic_json_replace(path: Path, value: Mapping[str, Any]) -> None:
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temporary_path = Path(temporary)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def _request_fingerprint(
    config: Mapping[str, Any], *, session_id: str, turn_id: str, user_message: Any
) -> str:
    return _canonical_sha(
        {
            "exception_sha256": config["exception_sha256"],
            "session_id": session_id,
            "turn_id": turn_id,
            "user_message_sha256": hashlib.sha256(
                (user_message if isinstance(user_message, str) else repr(user_message)).encode(
                    "utf-8", errors="surrogatepass"
                )
            ).hexdigest(),
        }
    )


def _claim_nonce(
    config: Mapping[str, Any],
    *,
    roots: tuple[Path, ...],
    session_id: str,
    turn_id: str,
    user_message: Any,
    restored_session: bool,
) -> Path:
    store = _secure_nonce_store(config["nonce_store"], roots)
    nonce_name = hashlib.sha256(config["nonce"].encode()).hexdigest()
    path = store / f"{nonce_name}.management.json"
    lock_path = store / ".management-exception.lock"
    request_fingerprint = _request_fingerprint(
        config,
        session_id=session_id,
        turn_id=turn_id,
        user_message=user_message,
    )
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(lock_fd, "r+b", closefd=True) as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            if path.exists():
                if path.is_symlink():
                    raise ManagementExceptionError("management nonce claim is a symlink")
                ledger = _load_json(path, "management nonce ledger")
                immutable = {
                    "schema_version": NONCE_SCHEMA,
                    "nonce_sha256": nonce_name,
                    "exception_sha256": config["exception_sha256"],
                    "principal": config["principal"],
                    "expires_at": config["expires_at"],
                    "max_sessions": 1,
                    "max_turns": config["max_turns"],
                    "session_id": session_id,
                    "acceptance_event": False,
                    "p_series_eligible": False,
                    "promotion_authorized": False,
                }
                for key, expected in immutable.items():
                    if ledger.get(key) != expected:
                        raise ManagementExceptionError("management nonce replay or changed retry refused")
                turns = ledger.get("turns")
                if not isinstance(turns, dict):
                    raise ManagementExceptionError("management nonce ledger turns are malformed")
                existing = turns.get(turn_id)
                if existing is not None:
                    if existing != request_fingerprint:
                        raise ManagementExceptionError("changed exact retry refused")
                    return path
                if len(turns) >= config["max_turns"]:
                    raise ManagementExceptionError("management exception turn budget exhausted")
                turns[turn_id] = request_fingerprint
                ledger["turns"] = turns
                _atomic_json_replace(path, ledger)
                return path

            if restored_session:
                raise ManagementExceptionError("restored session cannot acquire a new management exception")
            ledger = {
                "schema_version": NONCE_SCHEMA,
                "nonce_sha256": nonce_name,
                "exception_sha256": config["exception_sha256"],
                "principal": config["principal"],
                "expires_at": config["expires_at"],
                "max_sessions": 1,
                "max_turns": config["max_turns"],
                "session_id": session_id,
                "turns": {turn_id: request_fingerprint},
                "acceptance_event": False,
                "p_series_eligible": False,
                "promotion_authorized": False,
            }
            raw = (json.dumps(ledger, sort_keys=True, separators=(",", ":")) + "\n").encode()
            try:
                claim_fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError as exc:
                raise ManagementExceptionError("concurrent management nonce claim refused") from exc
            with os.fdopen(claim_fd, "wb", closefd=True) as claim_handle:
                claim_handle.write(raw)
                claim_handle.flush()
                os.fsync(claim_handle.fileno())
            directory_fd = os.open(store, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            return path
    except OSError as exc:
        raise ManagementExceptionError(f"atomic management nonce operation failed: {exc}") from exc


def _check_scope(config: Mapping[str, Any], *, session_id: str) -> None:
    if config["allowed_mode"] != "advisory":
        raise ManagementExceptionError("management exception mode is not advisory")
    if config["allowed_session_ids"] != [session_id]:
        raise ManagementExceptionError("management exception session scope mismatch")
    if config["max_sessions"] != 1 or config["max_turns"] > 3:
        raise ManagementExceptionError("management exception budget exceeds hard limits")


def authorize_management_exception(
    outer_config: Mapping[str, Any],
    *,
    session_id: str,
    turn_id: str,
    user_message: Any,
    restored_session: bool,
    verify_control_plane: Callable[[], Any],
    verify_candidate: Callable[[], tuple[str, str, str, tuple[tuple[str, str], ...]]],
    now: datetime | None = None,
) -> tuple[dict[str, Any], ManagementRuntimeToken, Any, tuple[str, str, str, tuple[tuple[str, str], ...]]]:
    """Authorize one advisory turn, claiming the custom nonce atomically.

    The two callbacks keep the existing normal control-plane and installed
    candidate verifiers authoritative without importing or changing their
    behavior in this separate lane.
    """
    config = outer_config.get("management_exception")
    if not isinstance(config, Mapping) or config.get("enabled") is not True:
        raise ManagementExceptionError("management exception is absent or disabled")
    if outer_config.get("mode") != "advisory":
        raise ManagementExceptionError("management exception requires advisory mode")
    if not session_id or not turn_id:
        raise ManagementExceptionError("management exception requires exact session and turn IDs")

    workspace = _absolute_directory(outer_config["activation_workspace"], "activation_workspace")
    repo_root = Path(__file__).resolve().parents[1]
    control_root = Path(str(outer_config["control_plane_root"])).resolve(strict=False)
    candidate_manifest = _absolute_file(config["candidate_manifest_path"], "candidate_manifest")
    try:
        candidate_manifest.relative_to(workspace)
    except ValueError as exc:
        raise ManagementExceptionError("candidate manifest must be inside activation workspace") from exc
    _require_hash(candidate_manifest, config["candidate_manifest_sha256"], "candidate_manifest")
    _validate_candidate_manifest_identity(candidate_manifest, config)
    _verify_clean_candidate_git(
        repo_root,
        expected_commit=config["candidate_commit"],
        expected_tree=config["candidate_tree"],
    )

    exception = _absolute_file(config["exception_path"], "management exception")
    signature = _absolute_file(config["signature_path"], "management exception signature")
    signers = _absolute_file(
        config["allowed_signers_path"], "management exception allowed signers", stable_parent=True
    )
    sealed_root_raw = Path(str(config["sealed_packet_root"])).resolve(strict=False)
    external_roots = (workspace, repo_root, control_root, sealed_root_raw)
    for path, label in (
        (exception, "management exception"),
        (signature, "management exception signature"),
        (signers, "management exception allowed signers"),
    ):
        _require_external(path, external_roots, label)
    _require_hash(exception, config["exception_sha256"], "management exception")
    _require_hash(signers, config["allowed_signers_sha256"], "management exception allowed signers")
    identities = {path: _identity(path) for path in (exception, signature, signers)}
    document = _load_json(exception, "management exception")
    _validate_document({**outer_config, **config}, document)
    _verify_signature(exception, signature, signers, config["principal"])
    for path, identity in identities.items():
        if _identity(path) != identity:
            raise ManagementExceptionError(f"signed management input changed during verification: {path}")

    current = now or datetime.now(timezone.utc)
    created = _parse_time(config["created_at"], "management_exception.created_at")
    expires = _parse_time(config["expires_at"], "management_exception.expires_at")
    if current < created:
        raise ManagementExceptionError("management exception is not yet valid")
    if current >= expires:
        raise ManagementExceptionError("management exception expired")
    if (expires - created).total_seconds() > min(config["max_duration_seconds"], MAX_DURATION_SECONDS):
        raise ManagementExceptionError("management exception authorization interval is overlong")
    _check_scope(config, session_id=session_id)

    nonce_path = _claim_nonce(
        config,
        roots=(workspace, repo_root, control_root, sealed_root_raw),
        session_id=session_id,
        turn_id=turn_id,
        user_message=user_message,
        restored_session=restored_session,
    )

    control_result = verify_control_plane()
    _verify_sealed_packet(config)
    candidate_result = verify_candidate()
    manifest_sha, root_sha, _router_sha, _digests = candidate_result
    if manifest_sha != config["candidate_manifest_sha256"] or root_sha != config["candidate_root_sha256"]:
        raise ManagementExceptionError("installed candidate does not match signed management exception")
    _validate_scanner_evidence(config)
    _validate_rollback(config)
    _validate_live_prestate(config)
    _validate_monitor(config, now=current)

    token = ManagementRuntimeToken(
        exception_path=config["exception_path"],
        exception_sha256=config["exception_sha256"],
        signature_path=config["signature_path"],
        allowed_signers_path=config["allowed_signers_path"],
        allowed_signers_sha256=config["allowed_signers_sha256"],
        principal=config["principal"],
        nonce=config["nonce"],
        nonce_path=str(nonce_path),
        request_fingerprint=_request_fingerprint(
            config,
            session_id=session_id,
            turn_id=turn_id,
            user_message=user_message,
        ),
        session_id=session_id,
        turn_id=turn_id,
        expires_at=config["expires_at"],
        max_turns=config["max_turns"],
        candidate_manifest_path=config["candidate_manifest_path"],
        candidate_manifest_sha256=config["candidate_manifest_sha256"],
        candidate_root_sha256=config["candidate_root_sha256"],
        candidate_commit=config["candidate_commit"],
        candidate_tree=config["candidate_tree"],
        scanner_receipt_path=config["scanner_receipt_path"],
        scanner_receipt_sha256=config["scanner_receipt_sha256"],
        scanner_adjudication_path=config["scanner_adjudication_path"],
        scanner_adjudication_sha256=config["scanner_adjudication_sha256"],
        sandbox_rollback_receipt_path=config["sandbox_rollback_receipt_path"],
        sandbox_rollback_receipt_sha256=config["sandbox_rollback_receipt_sha256"],
        current_live_prestate_path=config["current_live_prestate_path"],
        live_prestate_sha256=config["live_prestate_sha256"],
        monitor_status_path=config["monitor_status_path"],
        monitor_status_sha256=config["monitor_status_sha256"],
        rollback_controller_path=config["rollback_controller_path"],
        rollback_controller_sha256=config["rollback_controller_sha256"],
        sealed_packet_root=config["sealed_packet_root"],
        sealed_packet_verifier_sha256=config["sealed_packet_verifier_sha256"],
        sealed_packet_manifest_sha256=config["sealed_packet_manifest_sha256"],
        sealed_packet_payload_root_sha256=config["sealed_packet_payload_root_sha256"],
    )
    return authority_decision(), token, control_result, candidate_result


def revalidate_management_runtime(token: ManagementRuntimeToken, *, now: datetime | None = None) -> None:
    """Fail closed immediately before every provider attempt.

    This catches mid-turn expiry, live-prestate drift, a dead monitor/timer,
    rollback-controller replacement, sealed-verifier failure, and ledger drift.
    It never increments the turn budget or writes any state.
    """
    current = now or datetime.now(timezone.utc)
    if current >= _parse_time(token.expires_at, "management runtime expires_at"):
        raise ManagementExceptionError("management exception expired during turn")
    exception = _absolute_file(token.exception_path, "management exception")
    _require_hash(exception, token.exception_sha256, "management exception")
    signature = _absolute_file(token.signature_path, "management exception signature")
    signers = _absolute_file(
        token.allowed_signers_path,
        "management exception allowed signers",
        stable_parent=True,
    )
    _require_hash(signers, token.allowed_signers_sha256, "management exception allowed signers")
    _verify_signature(exception, signature, signers, token.principal)
    for path_value, expected, label in (
        (
            token.candidate_manifest_path,
            token.candidate_manifest_sha256,
            "candidate_manifest",
        ),
        (token.scanner_receipt_path, token.scanner_receipt_sha256, "scanner_receipt"),
        (
            token.scanner_adjudication_path,
            token.scanner_adjudication_sha256,
            "scanner_adjudication",
        ),
        (
            token.sandbox_rollback_receipt_path,
            token.sandbox_rollback_receipt_sha256,
            "sandbox_rollback_receipt",
        ),
    ):
        evidence = _absolute_file(path_value, label)
        _require_hash(evidence, expected, label)
    candidate_manifest = _absolute_file(token.candidate_manifest_path, "candidate_manifest")
    _validate_candidate_manifest_identity(
        candidate_manifest,
        {
            "candidate_commit": token.candidate_commit,
            "candidate_tree": token.candidate_tree,
            "candidate_root_sha256": token.candidate_root_sha256,
        },
    )
    _verify_clean_candidate_git(
        Path(__file__).resolve().parents[1],
        expected_commit=token.candidate_commit,
        expected_tree=token.candidate_tree,
    )
    controller = _absolute_file(token.rollback_controller_path, "rollback_controller")
    _require_hash(controller, token.rollback_controller_sha256, "rollback_controller")
    live = _absolute_file(token.current_live_prestate_path, "current_live_prestate")
    _require_hash(live, token.live_prestate_sha256, "current_live_prestate")
    _validate_monitor(
        {
            "monitor_status_path": token.monitor_status_path,
            "monitor_status_sha256": token.monitor_status_sha256,
            "expires_at": token.expires_at,
            "rollback_controller_sha256": token.rollback_controller_sha256,
        },
        now=current,
    )
    nonce_path = _absolute_file(token.nonce_path, "management nonce ledger", readonly=False)
    ledger = _load_json(nonce_path, "management nonce ledger")
    exact_ledger = {
        "schema_version": NONCE_SCHEMA,
        "nonce_sha256": hashlib.sha256(token.nonce.encode()).hexdigest(),
        "exception_sha256": token.exception_sha256,
        "principal": token.principal,
        "expires_at": token.expires_at,
        "max_sessions": 1,
        "max_turns": token.max_turns,
        "session_id": token.session_id,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    for key, expected in exact_ledger.items():
        if ledger.get(key) != expected:
            raise ManagementExceptionError(f"management nonce ledger drifted: {key}")
    turns = ledger.get("turns")
    if (
        not isinstance(turns, dict)
        or turns.get(token.turn_id) != token.request_fingerprint
        or len(turns) > token.max_turns
    ):
        raise ManagementExceptionError("management turn budget ledger drifted")
    # The exact sealed verifier is rerun so verifier death or packet drift is a
    # pre-dispatch rollback trigger, not merely a next-turn check.
    _verify_sealed_packet(
        {
            "sealed_packet_root": token.sealed_packet_root,
            "sealed_packet_verifier_sha256": token.sealed_packet_verifier_sha256,
            "sealed_packet_manifest_sha256": token.sealed_packet_manifest_sha256,
            "sealed_packet_payload_root_sha256": token.sealed_packet_payload_root_sha256,
        }
    )
