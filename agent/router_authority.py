"""Fail-closed Router Stable authority integration for Hermes.

The provider-free router is never imported until an immutable control-plane
packet and a full preacceptance bundle have both passed their deterministic
verifiers.  Disabled mode performs no packet, signature, or subprocess work.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import threading
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

_VALID_MODES = frozenset({"off", "shadow", "advisory"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PACKET_PASS = "PASS_SEALED_ROUTER_AUTHORITY_CONTROL_PLANE"
_PACKET_ID = "router-stable-authority-control-plane-v1.1-20260731T074301Z"
_PACKET_MANIFEST_SCHEMA = "router-authority-control-plane-manifest-v1"
_PACKET_SEAL_SCHEMA = "router-authority-control-plane-seal-v1"
_PACKET_CLASSIFICATION = "PREPARATION_WAVE_READY_REAL_AUTHORITY_UNPROVEN"
_GATE_PASS = "PASS_PREACCEPTANCE_AUTHORITY_BAR"
_REQUIRED_ACCEPTED_PATHS = (
    "agent/skill_router.py",
    "agent/router_authority.py",
    "agent/conversation_loop.py",
    "agent/agent_init.py",
    "hermes_cli/config.py",
    "scripts/router_stable_build.py",
    "scripts/router_stable_provider_observer.py",
)
_ENABLED_KEYS = frozenset(
    {
        "mode",
        "control_plane_root",
        "control_plane_manifest_sha256",
        "control_plane_seal_sha256",
        "control_plane_verifier_sha256",
        "authority_gate_sha256",
        "guarded_launcher_sha256",
        "policy_sha256",
        "activation_workspace",
        "activation_bundle",
        "trust_root",
        "trust_root_sha256",
        "allowed_signers",
        "allowed_signers_sha256",
    }
)
_FORBIDDEN_ROUTER_IMPORT_ROOTS = frozenset(
    {"anthropic", "httpx", "openai", "requests", "socket", "subprocess", "urllib"}
)


class RouterAuthorityConfigError(RuntimeError):
    """Raised when an enabled Router Stable config is incomplete or ambiguous."""


class RouterAuthorityError(RuntimeError):
    """Raised before provider dispatch when Router Stable authority is unproven."""


@dataclass(frozen=True)
class RouterAuthoritySnapshot:
    mode: str
    packet_manifest_sha256: str
    packet_seal_sha256: str
    activation_bundle_sha256: str
    candidate_manifest_sha256: str
    candidate_root_commitment: str
    router_sha256: str = ""
    installed_file_digests: tuple[tuple[str, str], ...] = ()
    management_exception: bool = False
    management_decision: tuple[tuple[str, Any], ...] = ()
    management_runtime_token: Any = None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json_sha256(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _require_sha(value: Any, label: str) -> str:
    text = str(value or "").strip().lower()
    if not _SHA256_RE.fullmatch(text):
        raise RouterAuthorityConfigError(f"{label} must be exactly 64 lowercase hex characters")
    return text


def _assert_no_symlink_components(path: Path) -> None:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise RouterAuthorityError(f"symlink component refused: {current}")


def _absolute_directory(value: Any, label: str, *, readonly: bool = False) -> Path:
    raw = Path(str(value or ""))
    if not raw.is_absolute():
        raise RouterAuthorityError(f"{label} must be an absolute path")
    _assert_no_symlink_components(raw)
    path = raw.resolve(strict=True)
    if not path.is_dir():
        raise RouterAuthorityError(f"{label} is not a directory: {path}")
    if readonly and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise RouterAuthorityError(f"{label} must be read-only: {path}")
    return path


def _absolute_file(
    value: Any, label: str, *, readonly: bool = False, stable_parent: bool = False
) -> Path:
    raw = Path(str(value or ""))
    if not raw.is_absolute():
        raise RouterAuthorityError(f"{label} must be an absolute path")
    _assert_no_symlink_components(raw)
    path = raw.resolve(strict=True)
    if not path.is_file():
        raise RouterAuthorityError(f"{label} is not a regular file: {path}")
    if readonly and stat.S_IMODE(path.stat().st_mode) & 0o222:
        raise RouterAuthorityError(f"{label} must be read-only: {path}")
    if stable_parent and stat.S_IMODE(path.parent.stat().st_mode) & 0o222:
        raise RouterAuthorityError(f"{label} parent must be non-writable: {path.parent}")
    return path


def _within(root: Path, relative: Any, label: str) -> Path:
    rel = Path(str(relative or ""))
    if rel.is_absolute() or ".." in rel.parts:
        raise RouterAuthorityError(f"{label} must be a safe relative path")
    raw = root / rel
    _assert_no_symlink_components(raw)
    resolved = raw.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise RouterAuthorityError(f"{label} escapes its authority root") from exc
    return resolved


def _require_file_hash(path: Path, expected: str, label: str) -> None:
    actual = _sha256(path)
    if actual != expected:
        raise RouterAuthorityError(f"{label} hash mismatch: expected {expected}, got {actual}")


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RouterAuthorityError(f"cannot parse {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise RouterAuthorityError(f"{label} must be a JSON object")
    return data


def _sanitized_env() -> dict[str, str]:
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }


def _run_json(command: list[str], cwd: Path, label: str) -> dict[str, Any]:
    try:
        result = subprocess.run(
            command,
            cwd=str(cwd),
            env=_sanitized_env(),
            text=True,
            capture_output=True,
            timeout=45,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RouterAuthorityError(f"{label} could not execute: {exc}") from exc
    output = [line for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0 or not output:
        detail = (result.stderr or result.stdout).strip()[-1000:]
        raise RouterAuthorityError(f"{label} failed closed: {detail}")
    try:
        parsed = json.loads(output[-1])
    except json.JSONDecodeError as exc:
        raise RouterAuthorityError(f"{label} emitted non-JSON output") from exc
    if not isinstance(parsed, dict):
        raise RouterAuthorityError(f"{label} output must be a JSON object")
    return parsed


def normalize_router_stable_config(value: Any) -> dict[str, Any]:
    """Normalize config without filesystem access; enabled mode is strict."""
    if value is None:
        return {"mode": "off"}
    if not isinstance(value, Mapping):
        raise RouterAuthorityConfigError("agent.router_stable must be a mapping")
    mode = str(value.get("mode") or "off").strip().lower()
    if mode not in _VALID_MODES:
        raise RouterAuthorityConfigError(f"invalid agent.router_stable.mode: {mode!r}")
    if mode == "off":
        return {"mode": "off"}
    raw_management = value.get("management_exception")
    if "management_exception" in value:
        if not isinstance(raw_management, Mapping):
            raise RouterAuthorityConfigError(
                "agent.router_stable.management_exception must be a mapping"
            )
        if raw_management.get("enabled") is not True and dict(raw_management) != {"enabled": False}:
            raise RouterAuthorityConfigError(
                "disabled management_exception must contain only enabled: false"
            )
    has_management_exception = (
        isinstance(raw_management, Mapping) and raw_management.get("enabled") is True
    )
    allowed_keys = _ENABLED_KEYS | {"management_exception"}
    extras = set(value) - allowed_keys
    missing = _ENABLED_KEYS - set(value)
    if extras:
        raise RouterAuthorityConfigError(f"unknown enabled Router Stable keys: {sorted(extras)}")
    if missing:
        raise RouterAuthorityConfigError(f"missing enabled Router Stable keys: {sorted(missing)}")
    normalized: dict[str, Any] = {key: str(value[key]).strip() for key in _ENABLED_KEYS}
    normalized["mode"] = mode
    for key in _ENABLED_KEYS:
        if key.endswith("_sha256"):
            normalized[key] = _require_sha(normalized[key], f"agent.router_stable.{key}")
        elif key != "mode" and not normalized[key]:
            raise RouterAuthorityConfigError(f"agent.router_stable.{key} cannot be empty")
    if has_management_exception:
        from agent.router_management_exception import (
            ManagementExceptionConfigError,
            normalize_management_exception,
        )

        try:
            normalized["management_exception"] = normalize_management_exception(
                value["management_exception"], mode=mode
            )
        except ManagementExceptionConfigError as exc:
            raise RouterAuthorityConfigError(str(exc)) from exc
    return normalized


def _verify_packet(config: Mapping[str, str]) -> tuple[Path, dict[str, Any]]:
    root = _absolute_directory(config["control_plane_root"], "control_plane_root", readonly=True)
    expected = {
        "MANIFEST.json": config["control_plane_manifest_sha256"],
        "PACKET_SEAL.json": config["control_plane_seal_sha256"],
        "tools/verify_packet.py": config["control_plane_verifier_sha256"],
        "control_plane/authority_gate.py": config["authority_gate_sha256"],
        "control_plane/guarded_launcher.py": config["guarded_launcher_sha256"],
        "policy/GLOBAL_POLICY.json": config["policy_sha256"],
    }
    resolved: dict[str, Path] = {}
    for rel, digest in expected.items():
        path = _within(root, rel, rel)
        if not path.is_file():
            raise RouterAuthorityError(f"control-plane payload is not a regular file: {rel}")
        _require_file_hash(path, digest, rel)
        resolved[rel] = path
    manifest = _load_json(resolved["MANIFEST.json"], "control-plane manifest")
    seal = _load_json(resolved["PACKET_SEAL.json"], "control-plane seal")
    if manifest.get("schema_version") != _PACKET_MANIFEST_SCHEMA or manifest.get("packet_id") != _PACKET_ID:
        raise RouterAuthorityError("control-plane manifest is not the exact v1.1 packet identity")
    if manifest.get("policy_sha256") != config["policy_sha256"]:
        raise RouterAuthorityError("control-plane manifest policy digest mismatch")
    if seal.get("schema_version") != _PACKET_SEAL_SCHEMA or seal.get("classification") != _PACKET_CLASSIFICATION:
        raise RouterAuthorityError("control-plane seal semantics mismatch")
    if seal.get("manifest_sha256") != config["control_plane_manifest_sha256"]:
        raise RouterAuthorityError("control-plane seal does not bind configured manifest")
    if seal.get("payload_root_commitment") != manifest.get("payload_root_commitment"):
        raise RouterAuthorityError("control-plane payload root mismatch")
    if any(
        seal.get(name) is not False
        for name in ("acceptance_event", "p_series_eligible", "real_authority_created")
    ):
        raise RouterAuthorityError("control-plane seal improperly asserts real authority")
    status = _run_json(
        [sys.executable, "-I", "-B", str(resolved["tools/verify_packet.py"])],
        root,
        "sealed control-plane verifier",
    )
    if status.get("status") != _PACKET_PASS:
        raise RouterAuthorityError("sealed control-plane verifier did not emit its exact PASS token")
    if status.get("acceptance_event") is not False or status.get("p_series_eligible") is not False:
        raise RouterAuthorityError("control-plane packet improperly asserts candidate authority")
    return root, status


def _file_identity(path: Path) -> tuple[int, int, int, int, str]:
    info = path.stat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, _sha256(path))


def _require_external(path: Path, roots: tuple[Path, ...], label: str) -> None:
    for root in roots:
        try:
            path.relative_to(root)
        except ValueError:
            continue
        raise RouterAuthorityError(f"{label} must be external to {root}")


def _verify_activation(
    config: Mapping[str, str], packet_root: Path
) -> tuple[Path, dict[str, Any], dict[str, Any], str]:
    workspace = _absolute_directory(config["activation_workspace"], "activation_workspace")
    bundle = _absolute_file(config["activation_bundle"], "activation_bundle", readonly=True)
    try:
        bundle.relative_to(workspace)
    except ValueError as exc:
        raise RouterAuthorityError("activation_bundle must be inside activation_workspace") from exc
    trust_root = _absolute_file(
        config["trust_root"], "trust_root", readonly=True, stable_parent=True
    )
    signers = _absolute_file(
        config["allowed_signers"], "allowed_signers", readonly=True, stable_parent=True
    )
    repo_root = Path(__file__).resolve().parents[1]
    _require_external(trust_root, (workspace, repo_root, packet_root), "trust_root")
    _require_external(signers, (workspace, repo_root, packet_root), "allowed_signers")
    _require_file_hash(trust_root, config["trust_root_sha256"], "trust_root")
    _require_file_hash(signers, config["allowed_signers_sha256"], "allowed_signers")
    bundle_data = _load_json(bundle, "activation bundle")
    identities = {
        bundle: _file_identity(bundle),
        trust_root: _file_identity(trust_root),
        signers: _file_identity(signers),
    }
    gate = _within(packet_root, "control_plane/authority_gate.py", "authority gate")
    result = _run_json(
        [
            sys.executable,
            "-I",
            "-B",
            str(gate),
            "--workspace",
            str(workspace),
            "--bundle",
            str(bundle),
            "--trust-root",
            str(trust_root),
            "--trust-root-sha256",
            config["trust_root_sha256"],
            "--allowed-signers",
            str(signers),
            "--allowed-signers-sha256",
            config["allowed_signers_sha256"],
            "--stage",
            "preacceptance",
        ],
        packet_root,
        "Router Stable preacceptance gate",
    )
    if result.get("status") != _GATE_PASS:
        raise RouterAuthorityError("preacceptance gate did not emit its exact PASS token")
    if result.get("p_series_eligible") is not True or result.get("acceptance_event") is not False:
        raise RouterAuthorityError("preacceptance gate returned inconsistent authority flags")
    for path, before in identities.items():
        if _file_identity(path) != before:
            raise RouterAuthorityError(f"authority input changed during gate verification: {path}")
    return workspace, result, bundle_data, identities[bundle][-1]


def _installed_authority_paths(repo_root: Path) -> tuple[str, ...]:
    paths: set[str] = set(_REQUIRED_ACCEPTED_PATHS)
    paths.update({"hermes_constants.py", "run_agent.py"})
    for directory in ("agent", "gateway", "hermes_cli", "tools"):
        for path in (repo_root / directory).rglob("*.py"):
            if "__pycache__" not in path.parts and path.is_file():
                paths.add(path.relative_to(repo_root).as_posix())
    return tuple(sorted(paths))


def _assert_provider_free_router(source: bytes, path: Path) -> None:
    try:
        tree = ast.parse(source.decode("utf-8", errors="strict"), filename=str(path))
    except (UnicodeDecodeError, SyntaxError) as exc:
        raise RouterAuthorityError(f"accepted router source is invalid: {exc}") from exc
    for node in ast.walk(tree):
        roots: list[str] = []
        if isinstance(node, ast.Import):
            roots.extend(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.append(node.module.split(".", 1)[0])
        blocked = sorted(set(roots) & _FORBIDDEN_ROUTER_IMPORT_ROOTS)
        if blocked:
            raise RouterAuthorityError(f"router imports provider/network modules: {blocked}")


def _revalidate_installed_files(snapshot: RouterAuthoritySnapshot) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    if not snapshot.installed_file_digests:
        raise RouterAuthorityError("authority snapshot lacks installed file digests")
    for rel, expected in snapshot.installed_file_digests:
        path = _within(repo_root, rel, f"installed {rel}")
        _require_file_hash(path, expected, f"installed {rel}")


def _load_exact_router(snapshot: RouterAuthoritySnapshot) -> types.ModuleType:
    path = Path(__file__).resolve().with_name("skill_router.py")
    _assert_no_symlink_components(path)
    source = path.read_bytes()
    actual = hashlib.sha256(source).hexdigest()
    if actual != snapshot.router_sha256:
        raise RouterAuthorityError(
            f"router bytes changed after authority verification: expected {snapshot.router_sha256}, got {actual}"
        )
    _assert_provider_free_router(source, path)
    module = types.ModuleType(f"_hermes_authority_skill_router_{actual[:16]}")
    module.__file__ = str(path)
    module.__package__ = "agent"
    code = compile(source, str(path), "exec", dont_inherit=True, optimize=0)
    exec(code, module.__dict__)
    return module


def _verify_installed_candidate(
    workspace: Path, bundle: Mapping[str, Any]
) -> tuple[str, str, str, tuple[tuple[str, str], ...]]:
    row = bundle.get("candidate_manifest")
    if not isinstance(row, dict):
        raise RouterAuthorityError("activation bundle lacks candidate_manifest locator")
    manifest_path = _within(workspace, row.get("path"), "candidate_manifest.path")
    expected_manifest_sha = str(row.get("sha256") or "")
    manifest_raw = manifest_path.read_bytes()
    actual_manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    if actual_manifest_sha != expected_manifest_sha:
        raise RouterAuthorityError(
            f"candidate manifest hash mismatch: expected {expected_manifest_sha}, got {actual_manifest_sha}"
        )
    if expected_manifest_sha != str(bundle.get("candidate_manifest_sha256") or ""):
        raise RouterAuthorityError("candidate manifest digest disagrees with bundle")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RouterAuthorityError(f"cannot parse candidate manifest: {exc}") from exc
    if not isinstance(manifest, dict):
        raise RouterAuthorityError("candidate manifest must be a JSON object")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise RouterAuthorityError("candidate manifest files must be a list")
    by_path: dict[str, str] = {}
    for item in files:
        if isinstance(item, dict):
            rel = str(item.get("path") or "")
            digest = str(item.get("sha256") or "")
            if rel and _SHA256_RE.fullmatch(digest):
                if rel in by_path:
                    raise RouterAuthorityError(f"duplicate candidate manifest path: {rel}")
                by_path[rel] = digest
    repo_root = Path(__file__).resolve().parents[1]
    installed_digests: list[tuple[str, str]] = []
    for rel in _installed_authority_paths(repo_root):
        expected = by_path.get(rel)
        if expected is None:
            raise RouterAuthorityError(f"accepted candidate omits authority-relevant path: {rel}")
        installed = _within(repo_root, rel, f"installed {rel}")
        if not installed.is_file():
            raise RouterAuthorityError(f"installed authority path is not a file: {rel}")
        _require_file_hash(installed, expected, f"installed {rel}")
        installed_digests.append((rel, expected))
    router_sha = by_path["agent/skill_router.py"]
    router_source = (repo_root / "agent" / "skill_router.py").read_bytes()
    _assert_provider_free_router(router_source, repo_root / "agent" / "skill_router.py")
    root_commitment = str(bundle.get("candidate_root_commitment") or "")
    if not _SHA256_RE.fullmatch(root_commitment):
        raise RouterAuthorityError("candidate root commitment is malformed")
    return expected_manifest_sha, root_commitment, router_sha, tuple(installed_digests)


def _verify_management_installed_candidate(
    config: Mapping[str, Any]
) -> tuple[str, str, str, tuple[tuple[str, str], ...]]:
    management = config.get("management_exception")
    if not isinstance(management, Mapping):
        raise RouterAuthorityError("management exception config is absent")
    workspace = _absolute_directory(config["activation_workspace"], "activation_workspace")
    manifest_path = _absolute_file(
        management["candidate_manifest_path"], "candidate_manifest", readonly=True
    )
    try:
        relative = manifest_path.relative_to(workspace).as_posix()
    except ValueError as exc:
        raise RouterAuthorityError("candidate manifest must be inside activation workspace") from exc
    bundle = {
        "candidate_manifest": {
            "path": relative,
            "sha256": management["candidate_manifest_sha256"],
        },
        "candidate_manifest_sha256": management["candidate_manifest_sha256"],
        "candidate_root_commitment": management["candidate_root_sha256"],
    }
    return _verify_installed_candidate(workspace, bundle)


def verify_router_authority(
    config: Mapping[str, Any],
    *,
    agent: Any = None,
    user_message: Any = None,
) -> RouterAuthoritySnapshot:
    management = config.get("management_exception")
    if isinstance(management, Mapping) and management.get("enabled") is True:
        if agent is None:
            raise RouterAuthorityError("management exception verification requires an exact agent session")
        from agent.router_management_exception import (
            ManagementExceptionError,
            authorize_management_exception,
        )

        try:
            decision, runtime_token, control_result, candidate_result = (
                authorize_management_exception(
                    config,
                    session_id=str(getattr(agent, "session_id", "") or ""),
                    turn_id=str(getattr(agent, "_current_turn_id", "") or ""),
                    user_message=user_message,
                    restored_session=bool(
                        getattr(agent, "_router_management_restored_session", False)
                    ),
                    verify_control_plane=lambda: _verify_packet(config),
                    verify_candidate=lambda: _verify_management_installed_candidate(config),
                )
            )
        except ManagementExceptionError as exc:
            raise RouterAuthorityError(str(exc)) from exc
        packet_root, _packet_status = control_result
        del packet_root
        manifest_sha, root_commitment, router_sha, installed_digests = candidate_result
        return RouterAuthoritySnapshot(
            mode="advisory",
            packet_manifest_sha256=config["control_plane_manifest_sha256"],
            packet_seal_sha256=config["control_plane_seal_sha256"],
            activation_bundle_sha256=management["exception_sha256"],
            candidate_manifest_sha256=manifest_sha,
            candidate_root_commitment=root_commitment,
            router_sha256=router_sha,
            installed_file_digests=installed_digests,
            management_exception=True,
            management_decision=tuple(decision.items()),
            management_runtime_token=runtime_token,
        )

    packet_root, _ = _verify_packet(config)
    workspace, _, bundle, bundle_sha = _verify_activation(config, packet_root)
    manifest_sha, root_commitment, router_sha, installed_digests = _verify_installed_candidate(
        workspace, bundle
    )
    return RouterAuthoritySnapshot(
        mode=config["mode"],
        packet_manifest_sha256=config["control_plane_manifest_sha256"],
        packet_seal_sha256=config["control_plane_seal_sha256"],
        activation_bundle_sha256=bundle_sha,
        candidate_manifest_sha256=manifest_sha,
        candidate_root_commitment=root_commitment,
        router_sha256=router_sha,
        installed_file_digests=installed_digests,
    )


def prepare_authorized_turn_route(agent: Any, user_message: Any) -> dict[str, Any]:
    """Return one Router Stable result, refusing before provider dispatch."""
    config = getattr(agent, "_router_stable_config", {"mode": "off"})
    mode = str(config.get("mode") or "off") if isinstance(config, Mapping) else "off"
    if mode == "off":
        # An exception token is turn-local authority, never ambient session
        # state.  Turning Router Stable off must also remove any prior token.
        agent._router_management_runtime_token = None
        agent._router_management_authority = None
        prior_snapshot = getattr(agent, "_router_authority_snapshot", None)
        if getattr(prior_snapshot, "management_exception", False):
            agent._router_authority_snapshot = None
        return {
            "mode": "off",
            "status": "off",
            "context": "",
            "provider_calls": 0,
            "would_inject_bytes": 0,
        }
    management = config.get("management_exception") if isinstance(config, Mapping) else None
    management_active = isinstance(management, Mapping) and management.get("enabled") is True
    lock = getattr(agent, "_router_authority_lock", None)
    if lock is None:
        lock = threading.Lock()
        agent._router_authority_lock = lock
    with lock:
        if management_active:
            # Never cache management authority across turns. Expiry, nonce,
            # session/turn budget, rollback, monitor, and live-prestate checks
            # are deliberately fresh at every routing boundary. Clear prior
            # turn authority before attempting a fresh proof.
            agent._router_management_runtime_token = None
            agent._router_management_authority = None
            snapshot = verify_router_authority(config, agent=agent, user_message=user_message)
            if not snapshot.management_exception:
                raise RouterAuthorityError("management verification did not return management authority")
            decision = dict(snapshot.management_decision)
            if decision != {
                "status": "PASS_MANAGEMENT_BREAK_GLASS_ADVISORY_AUTHORIZED",
                "management_exception": True,
                "independent_review_waived": True,
                "acceptance_event": False,
                "p_series_eligible": False,
                "promotion_authorized": False,
                "mode": "advisory",
            }:
                raise RouterAuthorityError(
                    "management authority returned an impermissible classification"
                )
            agent._router_authority_snapshot = snapshot
            agent._router_management_runtime_token = snapshot.management_runtime_token
            agent._router_management_authority = decision
        else:
            # A prior management snapshot is never reusable after the exception
            # disappears. Fall back to the unchanged normal authority verifier.
            agent._router_management_runtime_token = None
            agent._router_management_authority = None
            snapshot = getattr(agent, "_router_authority_snapshot", None)
            if getattr(snapshot, "management_exception", False):
                snapshot = None
                agent._router_authority_snapshot = None
            if snapshot is None:
                snapshot = verify_router_authority(config)
                agent._router_authority_snapshot = snapshot
    _revalidate_installed_files(snapshot)
    router_module = _load_exact_router(snapshot)
    prepare_turn_route_for_agent = getattr(router_module, "prepare_turn_route_for_agent", None)
    if not callable(prepare_turn_route_for_agent):
        raise RouterAuthorityError("accepted router lacks prepare_turn_route_for_agent")

    result_object = prepare_turn_route_for_agent(agent, user_message, mode=mode)
    if not isinstance(result_object, dict):
        raise RouterAuthorityError("accepted router returned a non-object result")
    result: dict[str, Any] = result_object
    if result.get("provider_calls") != 0 or result.get("mode") != mode:
        raise RouterAuthorityError("router violated provider-free or mode-binding invariant")
    if snapshot.management_exception:
        decision = dict(snapshot.management_decision)
        # Keep the advisory routing payload distinct from authority semantics;
        # the nested object has the exact, non-promotional break-glass shape.
        result["authority"] = decision
        if decision != {
            "status": "PASS_MANAGEMENT_BREAK_GLASS_ADVISORY_AUTHORIZED",
            "management_exception": True,
            "independent_review_waived": True,
            "acceptance_event": False,
            "p_series_eligible": False,
            "promotion_authorized": False,
            "mode": "advisory",
        }:
            raise RouterAuthorityError("management authority returned an impermissible classification")
    agent._router_last_result = {
        key: result.get(key)
        for key in ("mode", "status", "revision", "selected", "skipped", "would_inject_bytes")
        if key in result
    }
    return result


def revalidate_management_exception(agent: Any) -> None:
    """Revalidate active management authority immediately before dispatch."""
    token = getattr(agent, "_router_management_runtime_token", None)
    if token is None:
        return
    if getattr(agent, "session_id", None) != getattr(token, "session_id", None):
        raise RouterAuthorityError("management exception session changed during turn")
    snapshot = getattr(agent, "_router_authority_snapshot", None)
    if not isinstance(snapshot, RouterAuthoritySnapshot) or snapshot.management_exception is not True:
        raise RouterAuthorityError("management exception snapshot is absent during turn")
    config = getattr(agent, "_router_stable_config", None)
    if not isinstance(config, Mapping):
        raise RouterAuthorityError("management exception config is absent during turn")
    # Re-run the exact control-plane verifier and installed-candidate hashes at
    # every provider-capable boundary; plugins cannot create a stale cache gap.
    _verify_packet(config)
    _revalidate_installed_files(snapshot)
    from agent.router_management_exception import (
        ManagementExceptionError,
        revalidate_management_runtime,
    )

    try:
        revalidate_management_runtime(token)
    except ManagementExceptionError as exc:
        raise RouterAuthorityError(str(exc)) from exc
