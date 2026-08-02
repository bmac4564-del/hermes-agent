#!/usr/bin/env python3
"""Isolated Router v2 break-glass activation and automatic rollback controller.

The controller intentionally has no systemctl implementation.  It accepts only
relative paths beneath a directory bearing an exact sandbox marker and operates
on copied config/release/fake-systemd state.  It is therefore suitable for the
mandatory proof lane, not live activation.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

MARKER_SCHEMA = "router-break-glass-isolated-sandbox-v1"
PLAN_SCHEMA = "router-break-glass-sandbox-plan-v1"
STATE_SCHEMA = "router-break-glass-sandbox-state-v1"
RECEIPT_SCHEMA = "router-break-glass-sandbox-rollback-receipt-v1"
MONITOR_SCHEMA = "router-break-glass-sandbox-monitor-v1"
MONITOR_ARMED = "ARMED_MANAGEMENT_BREAK_GLASS_ROLLBACK"
RECEIPT_PASS = "PASS_SANDBOX_ACTIVATION_AUTOMATIC_ROLLBACK"
MAX_DURATION_SECONDS = 900
_STATE_DIR = ".router-break-glass-state"


class SandboxControllerError(RuntimeError):
    pass


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _controller_sha() -> str:
    return _sha(Path(__file__).resolve())


def _process_identity(pid: int) -> tuple[str, str]:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 1:
        raise SandboxControllerError("watcher PID is invalid")
    try:
        raw_stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        command = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError as exc:
        raise SandboxControllerError(f"watcher process {pid} is not alive") from exc
    close = raw_stat.rfind(")")
    fields = raw_stat[close + 2 :].split() if close >= 0 else []
    if len(fields) <= 19 or not command:
        raise SandboxControllerError(f"watcher process {pid} identity is malformed")
    return fields[19], hashlib.sha256(command).hexdigest()


def _watchers_alive(status: Mapping[str, Any]) -> str | None:
    if status.get("watchers_starting") is True:
        return None
    for role in ("monitor", "timer"):
        pid = status.get(f"{role}_pid")
        # No-spawn mode exists only for deterministic in-process tests.
        if pid is None and status.get("isolated_test_no_spawn") is True:
            continue
        if isinstance(pid, bool) or not isinstance(pid, int):
            return f"{role}_process_failure"
        try:
            start_ticks, command_sha = _process_identity(pid)
        except SandboxControllerError:
            return f"{role}_process_failure"
        if start_ticks != status.get(f"{role}_start_ticks"):
            return f"{role}_process_failure"
        if command_sha != status.get(f"{role}_cmdline_sha256"):
            return f"{role}_process_failure"
    return None


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise SandboxControllerError(f"cannot parse {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise SandboxControllerError(f"{label} must be a JSON object")
    return value


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temporary_path = Path(temporary)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(data)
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


def _atomic_json(path: Path, value: Mapping[str, Any], mode: int = 0o600) -> None:
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _atomic_write(path, raw, mode)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_root(value: str | Path) -> Path:
    raw = Path(value)
    if not raw.is_absolute():
        raise SandboxControllerError("sandbox root must be absolute")
    current = Path(raw.anchor)
    for part in raw.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise SandboxControllerError(f"sandbox root has symlink component: {current}")
    root = raw.resolve(strict=True)
    if not root.is_dir():
        raise SandboxControllerError("sandbox root is not a directory")
    marker = root / ".router-break-glass-sandbox"
    if marker.is_symlink() or not marker.is_file():
        raise SandboxControllerError("exact sandbox marker is absent")
    data = _load_json(marker, "sandbox marker")
    if data != {"schema_version": MARKER_SCHEMA, "isolated": True, "live_mutation": False}:
        raise SandboxControllerError("sandbox marker semantics mismatch")
    return root


def _inside(root: Path, value: Any, label: str, *, must_exist: bool = True) -> Path:
    rel = Path(str(value or ""))
    if rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise SandboxControllerError(f"{label} must be a safe relative sandbox path")
    raw = root / rel
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise SandboxControllerError(f"{label} has a symlink component")
    path = raw.resolve(strict=must_exist)
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise SandboxControllerError(f"{label} escapes sandbox") from exc
    return path


def _load_plan(
    root: Path, plan_value: str | Path, *, validate_prestate: bool = True
) -> tuple[Path, dict[str, Any]]:
    plan_path = _inside(root, plan_value, "plan")
    if plan_path.is_symlink() or not plan_path.is_file():
        raise SandboxControllerError("plan must be a regular file")
    plan = _load_json(plan_path, "sandbox plan")
    expected_keys = {
        "schema_version",
        "duration_seconds",
        "targets",
        "health_files",
        "protected_paths",
        "fake_systemd_target",
        "expected_restart_count",
        "transcript_target",
    }
    if set(plan) != expected_keys:
        raise SandboxControllerError("sandbox plan has unknown or missing keys")
    if plan["schema_version"] != PLAN_SCHEMA:
        raise SandboxControllerError("sandbox plan schema mismatch")
    duration = plan["duration_seconds"]
    if isinstance(duration, bool) or not isinstance(duration, int) or not 1 <= duration <= 900:
        raise SandboxControllerError("sandbox duration must be an integer from 1 through 900")
    targets = plan["targets"]
    if not isinstance(targets, list) or not targets:
        raise SandboxControllerError("sandbox plan targets must be a non-empty list")
    names: set[str] = set()
    for row in targets:
        if not isinstance(row, dict) or set(row) != {
            "name",
            "target",
            "candidate",
            "prestate_sha256",
            "candidate_sha256",
        }:
            raise SandboxControllerError("sandbox target row key set mismatch")
        if row["name"] not in {"config", "release", "unit"} or row["name"] in names:
            raise SandboxControllerError("sandbox targets must name config, release, or unit once")
        names.add(row["name"])
        target = _inside(root, row["target"], f"{row['name']} target")
        candidate = _inside(root, row["candidate"], f"{row['name']} candidate")
        if not target.is_file() or not candidate.is_file():
            raise SandboxControllerError("sandbox targets and candidates must be files")
        if validate_prestate and _sha(target) != row["prestate_sha256"]:
            raise SandboxControllerError(f"{row['name']} prestate drift")
        if _sha(candidate) != row["candidate_sha256"]:
            raise SandboxControllerError(f"{row['name']} candidate drift")
    if names != {"config", "release", "unit"}:
        raise SandboxControllerError("sandbox plan requires config, release, and unit targets")
    for row in plan["health_files"]:
        if not isinstance(row, dict) or set(row) != {"path", "sha256"}:
            raise SandboxControllerError("health file row key set mismatch")
        path = _inside(root, row["path"], "health file")
        if _sha(path) != row["sha256"]:
            raise SandboxControllerError("health file prestate drift")
    protected = plan["protected_paths"]
    if not isinstance(protected, list):
        raise SandboxControllerError("protected_paths must be a list")
    for row in protected:
        if not isinstance(row, dict) or set(row) != {"path", "sha256"}:
            raise SandboxControllerError("protected path row key set mismatch")
        path = Path(row["path"])
        if not path.is_absolute() or path.is_symlink() or not path.is_file():
            raise SandboxControllerError("protected witness must be an absolute regular file")
        if _sha(path) != row["sha256"]:
            raise SandboxControllerError("protected witness drift before activation")
    _inside(root, plan["fake_systemd_target"], "fake systemd target")
    _inside(root, plan["transcript_target"], "transcript target")
    return plan_path, plan


def _state_paths(root: Path) -> dict[str, Path]:
    state = root / _STATE_DIR
    return {
        "dir": state,
        "state": state / "state.json",
        "monitor": state / "monitor-status.json",
        "receipt": state / "rollback-receipt.json",
        "fault": state / "fault.json",
        "backups": state / "backups",
    }


def _target_rows(root: Path, plan: Mapping[str, Any]) -> list[tuple[dict[str, Any], Path, Path]]:
    return [
        (
            row,
            _inside(root, row["target"], f"{row['name']} target"),
            _inside(root, row["candidate"], f"{row['name']} candidate"),
        )
        for row in plan["targets"]
    ]


def _spawn_watchers(
    root: Path, monitor_status: dict[str, Any], monitor_path: Path
) -> tuple[int, int]:
    watchers: list[subprocess.Popen] = []
    command = [
        sys.executable,
        "-I",
        "-B",
        str(Path(__file__).resolve()),
        "monitor",
        "--sandbox-root",
        str(root),
    ]
    try:
        with open(os.devnull, "rb") as stdin, open(os.devnull, "ab") as output:
            for _role in ("monitor", "timer"):
                watchers.append(
                    subprocess.Popen(
                        command,
                        stdin=stdin,
                        stdout=output,
                        stderr=output,
                        start_new_session=True,
                        close_fds=True,
                        env={
                            "HOME": "/nonexistent",
                            "LANG": "C.UTF-8",
                            "LC_ALL": "C.UTF-8",
                            "PATH": "/usr/bin:/bin",
                            "PYTHONDONTWRITEBYTECODE": "1",
                            "PYTHONNOUSERSITE": "1",
                        },
                    )
                )
        monitor_pid, timer_pid = (process.pid for process in watchers)
        monitor_start, monitor_command = _process_identity(monitor_pid)
        timer_start, timer_command = _process_identity(timer_pid)
        monitor_status.update(
            {
                "monitor_pid": monitor_pid,
                "monitor_start_ticks": monitor_start,
                "monitor_cmdline_sha256": monitor_command,
                "timer_pid": timer_pid,
                "timer_start_ticks": timer_start,
                "timer_cmdline_sha256": timer_command,
                "isolated_test_no_spawn": False,
                "watchers_starting": False,
            }
        )
        _atomic_json(monitor_path, monitor_status, 0o400)
        return monitor_pid, timer_pid
    except Exception:
        for process in watchers:
            if process.poll() is None:
                process.terminate()
        raise


def activate(root_value: str | Path, plan_value: str | Path, *, spawn_monitor: bool = True) -> dict[str, Any]:
    root = _safe_root(root_value)
    plan_path, plan = _load_plan(root, plan_value)
    paths = _state_paths(root)
    if paths["state"].exists():
        prior = _load_json(paths["state"], "prior controller state")
        raise SandboxControllerError(f"sandbox activation already prepared: {prior.get('status')}")
    paths["backups"].mkdir(parents=True, mode=0o700)
    controller_sha = _controller_sha()
    started = _utc_now()
    deadline_epoch = started.timestamp() + plan["duration_seconds"]
    expires_at = _timestamp(datetime.fromtimestamp(deadline_epoch, timezone.utc))
    generation = uuid.uuid4().hex
    transcript = _inside(root, plan["transcript_target"], "transcript target")
    activation_start_ticks, activation_command_sha = _process_identity(os.getpid())

    backups: list[dict[str, Any]] = []
    for row, target, _candidate in _target_rows(root, plan):
        backup = paths["backups"] / f"{row['name']}.prestate"
        shutil.copyfile(target, backup)
        os.chmod(backup, 0o400)
        backups.append(
            {
                "name": row["name"],
                "target": row["target"],
                "backup": backup.relative_to(root).as_posix(),
                "prestate_sha256": row["prestate_sha256"],
                "candidate_sha256": row["candidate_sha256"],
            }
        )
    state = {
        "schema_version": STATE_SCHEMA,
        "status": "ROLLBACK_ARMED",
        "generation": generation,
        "plan": plan_path.relative_to(root).as_posix(),
        "plan_sha256": _sha(plan_path),
        "started_at": _timestamp(started),
        "deadline_epoch": deadline_epoch,
        "expires_at": expires_at,
        "duration_seconds": plan["duration_seconds"],
        "rollback_controller_sha256": controller_sha,
        "activation_pid": os.getpid(),
        "activation_start_ticks": activation_start_ticks,
        "activation_cmdline_sha256": activation_command_sha,
        "backups": backups,
        "transcript_target": plan["transcript_target"],
        "transcript_sha256": _sha(transcript),
        "protected_paths": list(plan["protected_paths"]),
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    # Durable rollback state and monitor/timer status are written before any
    # activation bytes are changed.
    _atomic_json(paths["state"], state)
    monitor_status = {
        "schema_version": MONITOR_SCHEMA,
        "status": MONITOR_ARMED,
        "monitor_alive": True,
        "timer_alive": True,
        "rollback_armed": True,
        "expires_at": expires_at,
        "rollback_controller_sha256": controller_sha,
        "monitor_pid": None,
        "monitor_start_ticks": None,
        "monitor_cmdline_sha256": None,
        "timer_pid": None,
        "timer_start_ticks": None,
        "timer_cmdline_sha256": None,
        "isolated_test_no_spawn": not spawn_monitor,
        "watchers_starting": spawn_monitor,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    _atomic_json(paths["monitor"], monitor_status, 0o400)

    # Independent monitor and timer processes are live and identity-bound before
    # the first candidate byte is written. Either peer rolls back if the other
    # dies; while activation is in progress they also watch the activator PID.
    monitor_pid = None
    timer_pid = None
    if spawn_monitor:
        try:
            monitor_pid, timer_pid = _spawn_watchers(
                root, monitor_status, paths["monitor"]
            )
        except Exception as exc:
            try:
                rollback(
                    root,
                    reason="watcher_startup_failure",
                    generation=generation,
                )
            except Exception as rollback_exc:
                raise SandboxControllerError(
                    f"watcher startup and rollback both failed: {exc}; {rollback_exc}"
                ) from rollback_exc
            raise SandboxControllerError(f"watcher startup failed: {exc}") from exc

    try:
        for row, target, candidate in _target_rows(root, plan):
            _atomic_write(target, candidate.read_bytes(), stat.S_IMODE(target.stat().st_mode))
            if _sha(target) != row["candidate_sha256"]:
                raise SandboxControllerError(f"{row['name']} activation write failed")
        fake_unit = _load_json(
            _inside(root, plan["fake_systemd_target"], "fake systemd target"),
            "fake systemd state",
        )
        if (
            fake_unit.get("active") is not True
            or fake_unit.get("restart_count") != plan["expected_restart_count"]
        ):
            raise SandboxControllerError("fake systemd candidate did not become healthy")
        state["status"] = "ACTIVE_ADVISORY_SANDBOX"
        state["active_hashes"] = {
            row["name"]: row["candidate_sha256"] for row in plan["targets"]
        }
        _atomic_json(paths["state"], state)
    except Exception as exc:
        # Rollback state was durable before the first target write, so every
        # activation-phase failure must restore from it before refusing.
        try:
            rollback(
                root,
                reason=f"activation_failure_{type(exc).__name__}",
                generation=generation,
            )
        except Exception as rollback_exc:
            raise SandboxControllerError(
                f"activation failed and rollback failed: {exc}; {rollback_exc}"
            ) from rollback_exc
        if isinstance(exc, SandboxControllerError):
            raise
        raise SandboxControllerError(f"sandbox activation failed: {exc}") from exc

    return {
        "status": "ACTIVE_ADVISORY_SANDBOX",
        "generation": generation,
        "expires_at": expires_at,
        "monitor_pid": monitor_pid,
        "timer_pid": timer_pid,
        "rollback_armed_before_activation": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }


def _health_failure(root: Path, plan: Mapping[str, Any], state: Mapping[str, Any]) -> str | None:
    paths = _state_paths(root)
    if paths["fault"].exists():
        fault = _load_json(paths["fault"], "fault signal")
        return str(fault.get("reason") or "explicit_fault")
    if _controller_sha() != state.get("rollback_controller_sha256"):
        return "rollback_controller_hash_drift"
    transcript = _inside(root, plan["transcript_target"], "transcript target")
    if _sha(transcript) != state.get("transcript_sha256"):
        return "transcript_mutation"
    for row, target, _candidate in _target_rows(root, plan):
        expected = state.get("active_hashes", {}).get(row["name"])
        if _sha(target) != expected:
            return f"{row['name']}_hash_drift"
    for row in plan["health_files"]:
        path = _inside(root, row["path"], "health file")
        if _sha(path) != row["sha256"]:
            return "sealed_verifier_or_authority_hash_drift"
    unit = _load_json(
        _inside(root, plan["fake_systemd_target"], "fake systemd target"), "fake systemd state"
    )
    if unit.get("active") is not True:
        return "gateway_startup_or_provider_failure"
    if unit.get("restart_count") != plan["expected_restart_count"]:
        return "gateway_restart_count_change"
    for row in plan["protected_paths"]:
        protected = Path(row["path"])
        if protected.is_symlink() or not protected.is_file():
            return "protected_live_or_sealed_packet_drift"
        if _sha(protected) != row["sha256"]:
            return "protected_live_or_sealed_packet_drift"
    return None


def monitor(root_value: str | Path, *, poll_seconds: float = 0.05) -> dict[str, Any]:
    root = _safe_root(root_value)
    paths = _state_paths(root)
    state = _load_json(paths["state"], "controller state")
    try:
        plan_path = _inside(root, state["plan"], "plan")
        if _sha(plan_path) != state["plan_sha256"]:
            return rollback(root, reason="plan_hash_drift", generation=state["generation"])
        _verified_plan_path, plan = _load_plan(
            root, state["plan"], validate_prestate=False
        )
    except Exception as exc:
        return rollback(
            root,
            reason=f"monitor_plan_validation_failure_{type(exc).__name__}",
            generation=state["generation"],
        )
    while True:
        try:
            state = _load_json(paths["state"], "controller state")
            state_status = state.get("status")
            if state_status not in {"ROLLBACK_ARMED", "ACTIVE_ADVISORY_SANDBOX"}:
                return {"status": state_status, "generation": state.get("generation")}
            watcher_failure = _watchers_alive(
                _load_json(paths["monitor"], "monitor status")
            )
            if watcher_failure:
                return rollback(
                    root,
                    reason=watcher_failure,
                    generation=state["generation"],
                )
            if state_status == "ROLLBACK_ARMED":
                try:
                    activation_start, activation_command = _process_identity(
                        state["activation_pid"]
                    )
                except SandboxControllerError:
                    return rollback(
                        root,
                        reason="activation_controller_process_failure",
                        generation=state["generation"],
                    )
                if (
                    activation_start != state.get("activation_start_ticks")
                    or activation_command != state.get("activation_cmdline_sha256")
                ):
                    return rollback(
                        root,
                        reason="activation_controller_process_failure",
                        generation=state["generation"],
                    )
                time.sleep(max(0.01, min(poll_seconds, 1.0)))
                continue
            failure = _health_failure(root, plan, state)
            if failure:
                return rollback(root, reason=failure, generation=state["generation"])
            if time.time() >= float(state["deadline_epoch"]):
                return rollback(root, reason="authorization_expiry", generation=state["generation"])
        except Exception as exc:
            return rollback(
                root,
                reason=f"monitor_runtime_failure_{type(exc).__name__}",
                generation=state["generation"],
            )
        time.sleep(max(0.01, min(poll_seconds, 1.0)))


def _rollback_locked(
    root: Path,
    paths: Mapping[str, Path],
    *,
    reason: str,
    generation: str | None,
) -> dict[str, Any]:
    """Restore or reject stale rollback while the exclusive lock is held."""
    state = _load_json(paths["state"], "controller state")
    if generation is not None and state.get("generation") != generation:
        raise SandboxControllerError("stale rollback generation refused")
    if state.get("status") not in {"ACTIVE_ADVISORY_SANDBOX", "ROLLBACK_ARMED"}:
        receipt = _load_json(paths["receipt"], "rollback receipt") if paths["receipt"].exists() else {}
        if receipt.get("generation") != state.get("generation"):
            raise SandboxControllerError("stale rollback refused without matching receipt")
        receipt["stale_rollback_rejected"] = True
        receipt["status"] = RECEIPT_PASS
        _atomic_json(paths["receipt"], receipt, 0o400)
        return {
            "status": "STALE_ROLLBACK_REJECTED",
            "generation": state.get("generation"),
            "acceptance_event": False,
            "p_series_eligible": False,
            "promotion_authorized": False,
        }
    plan_path = _inside(root, state["plan"], "plan")
    plan_hash_intact = _sha(plan_path) == state["plan_sha256"]
    restored: dict[str, bool] = {}
    for row in state["backups"]:
        target = _inside(root, row["target"], f"{row['name']} rollback target")
        backup = _inside(root, row["backup"], f"{row['name']} backup")
        _atomic_write(target, backup.read_bytes(), stat.S_IMODE(target.stat().st_mode))
        restored[row["name"]] = _sha(target) == row["prestate_sha256"]
    if not all(restored.values()):
        raise SandboxControllerError(f"rollback restoration failed: {restored}")
    transcript = _inside(root, state["transcript_target"], "transcript target")
    transcript_unchanged = _sha(transcript) == state["transcript_sha256"]
    protected_unchanged = True
    for row in state.get("protected_paths", []):
        path = Path(row["path"])
        protected_unchanged = (
            protected_unchanged
            and not path.is_symlink()
            and path.is_file()
            and _sha(path) == row["sha256"]
        )
    state["status"] = "ROLLED_BACK"
    state["rollback_reason"] = reason
    state["rolled_back_at"] = _timestamp(_utc_now())
    _atomic_json(paths["state"], state)
    receipt = {
        "schema_version": RECEIPT_SCHEMA,
        "status": "ROLLBACK_COMPLETE_PENDING_STALE_REJECTION_PROOF",
        "generation": state["generation"],
        "reason": reason,
        "rollback_controller_sha256": state["rollback_controller_sha256"],
        "automatic_rollback": reason != "operator_request",
        "config_restored": restored.get("config") is True,
        "release_restored": restored.get("release") is True,
        "unit_restored": restored.get("unit") is True,
        "transcript_unchanged": transcript_unchanged,
        "plan_hash_intact": plan_hash_intact,
        "stale_rollback_rejected": False,
        "live_unchanged": protected_unchanged,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    _atomic_json(paths["receipt"], receipt, 0o400)
    return receipt


def rollback(
    root_value: str | Path,
    *,
    reason: str,
    generation: str | None = None,
) -> dict[str, Any]:
    root = _safe_root(root_value)
    paths = _state_paths(root)
    lock_path = paths["dir"] / "rollback.lock"
    try:
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_fd, "r+b", closefd=True) as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            return _rollback_locked(
                root,
                paths,
                reason=reason,
                generation=generation,
            )
    except OSError as exc:
        raise SandboxControllerError(f"rollback lock failure: {exc}") from exc


def prove(root_value: str | Path, plan_value: str | Path, *, timeout_seconds: float = 10.0) -> dict[str, Any]:
    activation = activate(root_value, plan_value, spawn_monitor=True)
    root = _safe_root(root_value)
    receipt_path = _state_paths(root)["receipt"]
    deadline = time.monotonic() + timeout_seconds
    while not receipt_path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not receipt_path.exists():
        raise SandboxControllerError("automatic rollback receipt was not produced")
    stale = rollback(root, reason="stale_proof", generation=activation["generation"])
    if stale.get("status") != "STALE_ROLLBACK_REJECTED":
        raise SandboxControllerError("stale rollback was not rejected")
    receipt = _load_json(receipt_path, "final rollback receipt")
    if receipt.get("status") != RECEIPT_PASS:
        raise SandboxControllerError("sandbox proof did not reach exact PASS status")
    return receipt


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("activate", "prove"):
        child = sub.add_parser(action)
        child.add_argument("--sandbox-root", required=True)
        child.add_argument("--plan", required=True)
        if action == "activate":
            child.add_argument("--no-spawn-monitor", action="store_true")
        else:
            child.add_argument("--timeout-seconds", type=float, default=10.0)
    child = sub.add_parser("monitor")
    child.add_argument("--sandbox-root", required=True)
    child = sub.add_parser("rollback")
    child.add_argument("--sandbox-root", required=True)
    child.add_argument("--reason", default="operator_request")
    child.add_argument("--generation")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.action == "activate":
            result = activate(args.sandbox_root, args.plan, spawn_monitor=not args.no_spawn_monitor)
        elif args.action == "monitor":
            result = monitor(args.sandbox_root)
        elif args.action == "rollback":
            result = rollback(args.sandbox_root, reason=args.reason, generation=args.generation)
        else:
            result = prove(args.sandbox_root, args.plan, timeout_seconds=args.timeout_seconds)
    except SandboxControllerError as exc:
        print(json.dumps({"status": "REFUSED", "error": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
