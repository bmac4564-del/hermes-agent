from __future__ import annotations

import ast
import hashlib
import json
import os
import signal
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from scripts import router_break_glass_controller as controller


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def _sandbox(tmp_path: Path, *, duration: int = 30, healthy_unit: bool = True):
    root = tmp_path / "isolated"
    root.mkdir(parents=True)
    _json(
        root / ".router-break-glass-sandbox",
        {
            "schema_version": controller.MARKER_SCHEMA,
            "isolated": True,
            "live_mutation": False,
        },
    )
    protected = tmp_path / "protected-live-witness"
    protected.write_text("unchanged-live-authority\n", encoding="utf-8")
    transcript = root / "evidence" / "transcript.jsonl"
    transcript.parent.mkdir()
    transcript.write_text('{"event":"sealed"}\n', encoding="utf-8")
    health = root / "evidence" / "verifier.sha256"
    health.write_text("immutable verifier witness\n", encoding="utf-8")

    specifications = {
        "config": (b"router_stable: off\n", b"router_stable: advisory\n"),
        "release": (b"release-old\n", b"release-router-v2\n"),
        "unit": (
            b'{"active":true,"restart_count":0}\n',
            json.dumps(
                {"active": healthy_unit, "restart_count": 1}, sort_keys=True
            ).encode()
            + b"\n",
        ),
    }
    targets = []
    original: dict[str, bytes] = {}
    candidate: dict[str, bytes] = {}
    for name, (before, after) in specifications.items():
        target = root / "copied" / f"{name}.state"
        source = root / "candidate" / f"{name}.state"
        target.parent.mkdir(exist_ok=True)
        source.parent.mkdir(exist_ok=True)
        target.write_bytes(before)
        source.write_bytes(after)
        original[name] = before
        candidate[name] = after
        targets.append(
            {
                "name": name,
                "target": target.relative_to(root).as_posix(),
                "candidate": source.relative_to(root).as_posix(),
                "prestate_sha256": _sha(target),
                "candidate_sha256": _sha(source),
            }
        )
    plan = {
        "schema_version": controller.PLAN_SCHEMA,
        "duration_seconds": duration,
        "targets": targets,
        "health_files": [
            {"path": health.relative_to(root).as_posix(), "sha256": _sha(health)}
        ],
        "protected_paths": [{"path": str(protected), "sha256": _sha(protected)}],
        "fake_systemd_target": "copied/unit.state",
        "expected_restart_count": 1,
        "transcript_target": transcript.relative_to(root).as_posix(),
    }
    _json(root / "plan.json", plan)
    return root, plan, original, candidate, protected


def _targets(root: Path, plan: dict) -> dict[str, Path]:
    return {row["name"]: root / row["target"] for row in plan["targets"]}


def test_activation_arms_rollback_before_copy_and_manual_rollback_restores(tmp_path):
    root, plan, original, candidate, protected = _sandbox(tmp_path)
    protected_sha = _sha(protected)

    active = controller.activate(root, "plan.json", spawn_monitor=False)

    assert active == {
        "status": "ACTIVE_ADVISORY_SANDBOX",
        "generation": active["generation"],
        "expires_at": active["expires_at"],
        "monitor_pid": None,
        "timer_pid": None,
        "rollback_armed_before_activation": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
    }
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == candidate[name]
    state_dir = root / ".router-break-glass-state"
    monitor = json.loads((state_dir / "monitor-status.json").read_text())
    assert monitor["status"] == controller.MONITOR_ARMED
    assert monitor["rollback_armed"] is True
    for name, content in original.items():
        assert (state_dir / "backups" / f"{name}.prestate").read_bytes() == content

    receipt = controller.rollback(
        root, reason="operator_request", generation=active["generation"]
    )
    assert receipt["automatic_rollback"] is False
    assert receipt["config_restored"] is True
    assert receipt["release_restored"] is True
    assert receipt["unit_restored"] is True
    assert receipt["acceptance_event"] is False
    assert receipt["p_series_eligible"] is False
    assert receipt["promotion_authorized"] is False
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]
    assert _sha(protected) == protected_sha


def test_monitor_expiry_automatically_rolls_back_and_stale_retry_completes_proof(tmp_path):
    root, plan, original, _candidate, protected = _sandbox(tmp_path)
    active = controller.activate(root, "plan.json", spawn_monitor=False)
    state_path = root / ".router-break-glass-state" / "state.json"
    state = json.loads(state_path.read_text())
    state["deadline_epoch"] = 0
    controller._atomic_json(state_path, state)

    receipt = controller.monitor(root, poll_seconds=0.01)

    assert receipt["reason"] == "authorization_expiry"
    assert receipt["automatic_rollback"] is True
    assert receipt["status"] == "ROLLBACK_COMPLETE_PENDING_STALE_REJECTION_PROOF"
    assert receipt["live_unchanged"] is True
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]
    stale = controller.rollback(
        root, reason="stale_proof", generation=active["generation"]
    )
    assert stale["status"] == "STALE_ROLLBACK_REJECTED"
    final = json.loads(
        (root / ".router-break-glass-state" / "rollback-receipt.json").read_text()
    )
    assert final["status"] == controller.RECEIPT_PASS
    assert final["stale_rollback_rejected"] is True
    assert _sha(protected) == plan["protected_paths"][0]["sha256"]


def test_plan_drift_triggers_rollback_using_state_not_mutated_plan(tmp_path):
    root, plan, original, _candidate, _protected = _sandbox(tmp_path)
    controller.activate(root, "plan.json", spawn_monitor=False)
    (root / "plan.json").write_text("{}\n", encoding="utf-8")

    receipt = controller.monitor(root)

    assert receipt["reason"] == "plan_hash_drift"
    assert receipt["plan_hash_intact"] is False
    assert receipt["automatic_rollback"] is True
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]


def test_transcript_mutation_is_a_rollback_trigger(tmp_path):
    root, plan, original, _candidate, _protected = _sandbox(tmp_path)
    controller.activate(root, "plan.json", spawn_monitor=False)
    (root / plan["transcript_target"]).write_text("tampered\n", encoding="utf-8")

    receipt = controller.monitor(root)

    assert receipt["reason"] == "transcript_mutation"
    assert receipt["transcript_unchanged"] is False
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]


def test_activation_health_failure_rolls_back_partial_lane(tmp_path):
    root, plan, original, _candidate, _protected = _sandbox(
        tmp_path, healthy_unit=False
    )

    with pytest.raises(controller.SandboxControllerError, match="did not become healthy"):
        controller.activate(root, "plan.json", spawn_monitor=False)

    state = json.loads(
        (root / ".router-break-glass-state" / "state.json").read_text()
    )
    assert state["status"] == "ROLLED_BACK"
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]


def test_refuses_missing_marker_traversal_symlink_and_overlong_window(tmp_path):
    root, _plan, _original, _candidate, _protected = _sandbox(tmp_path)
    (root / ".router-break-glass-sandbox").unlink()
    with pytest.raises(controller.SandboxControllerError, match="marker"):
        controller.activate(root, "plan.json", spawn_monitor=False)

    root, plan, _original, _candidate, _protected = _sandbox(tmp_path / "again")
    with pytest.raises(controller.SandboxControllerError, match="safe relative"):
        controller.activate(root, "../plan.json", spawn_monitor=False)
    target = root / plan["targets"][0]["target"]
    target.unlink()
    target.symlink_to(root / plan["targets"][1]["target"])
    with pytest.raises(controller.SandboxControllerError, match="symlink"):
        controller.activate(root, "plan.json", spawn_monitor=False)

    root, _plan, _original, _candidate, _protected = _sandbox(
        tmp_path / "overlong", duration=901
    )
    with pytest.raises(controller.SandboxControllerError, match="1 through 900"):
        controller.activate(root, "plan.json", spawn_monitor=False)


def test_wrong_generation_is_refused_without_restoration(tmp_path):
    root, plan, _original, candidate, _protected = _sandbox(tmp_path)
    controller.activate(root, "plan.json", spawn_monitor=False)

    with pytest.raises(controller.SandboxControllerError, match="stale rollback generation"):
        controller.rollback(root, reason="stale", generation="wrong-generation")

    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == candidate[name]


def test_watchers_are_live_and_rollback_is_armed_before_first_candidate_write(
    tmp_path, monkeypatch
):
    root, plan, _original, _candidate, _protected = _sandbox(tmp_path, duration=30)
    first_target = root / plan["targets"][0]["target"]
    observed = []
    real_atomic_write = controller._atomic_write

    def checked_write(path, data, mode=0o600):
        if path == first_target and not observed:
            state_dir = root / ".router-break-glass-state"
            state = json.loads((state_dir / "state.json").read_text())
            status = json.loads((state_dir / "monitor-status.json").read_text())
            assert state["status"] == "ROLLBACK_ARMED"
            assert status["watchers_starting"] is False
            for role in ("monitor", "timer"):
                os.kill(status[f"{role}_pid"], 0)
            observed.append(True)
        return real_atomic_write(path, data, mode)

    monkeypatch.setattr(controller, "_atomic_write", checked_write)
    active = controller.activate(root, "plan.json", spawn_monitor=True)
    assert observed == [True]
    controller.rollback(root, reason="operator_requested", generation=active["generation"])
    for role in ("monitor", "timer"):
        pid = active[f"{role}_pid"]
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            reaped, _status = os.waitpid(pid, os.WNOHANG)
            if reaped:
                break
            time.sleep(0.02)
        else:
            os.kill(pid, signal.SIGTERM)
            os.waitpid(pid, 0)


@pytest.mark.parametrize("dead_role", ["monitor", "timer"])
def test_peer_watcher_death_triggers_automatic_rollback(tmp_path, dead_role):
    root, plan, original, _candidate, _protected = _sandbox(tmp_path, duration=30)
    active = controller.activate(root, "plan.json", spawn_monitor=True)
    dead_pid = active[f"{dead_role}_pid"]
    survivor_role = "timer" if dead_role == "monitor" else "monitor"
    survivor_pid = active[f"{survivor_role}_pid"]
    assert isinstance(dead_pid, int)
    assert isinstance(survivor_pid, int)

    os.kill(dead_pid, signal.SIGTERM)
    os.waitpid(dead_pid, 0)
    receipt_path = root / ".router-break-glass-state" / "rollback-receipt.json"
    deadline = time.monotonic() + 5
    while not receipt_path.exists() and time.monotonic() < deadline:
        time.sleep(0.02)

    assert receipt_path.exists()
    receipt = json.loads(receipt_path.read_text())
    assert receipt["reason"] == f"{dead_role}_process_failure"
    assert receipt["automatic_rollback"] is True
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]
    # Reap the surviving child after it observes the rolled-back state.
    survivor_deadline = time.monotonic() + 2
    while time.monotonic() < survivor_deadline:
        reaped, _status = os.waitpid(survivor_pid, os.WNOHANG)
        if reaped:
            break
        time.sleep(0.02)
    else:
        os.kill(survivor_pid, signal.SIGTERM)
        os.waitpid(survivor_pid, 0)


def test_concurrent_rollback_calls_are_serialized(tmp_path):
    root, plan, original, _candidate, _protected = _sandbox(tmp_path, duration=30)
    active = controller.activate(root, "plan.json", spawn_monitor=False)
    barrier = threading.Barrier(2)

    def invoke(reason):
        barrier.wait(timeout=2)
        return controller.rollback(
            root,
            reason=reason,
            generation=active["generation"],
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(invoke, ("concurrent_a", "concurrent_b")))

    statuses = {result["status"] for result in results}
    assert statuses == {
        "ROLLBACK_COMPLETE_PENDING_STALE_REJECTION_PROOF",
        "STALE_ROLLBACK_REJECTED",
    }
    receipt_path = root / ".router-break-glass-state" / "rollback-receipt.json"
    receipt = json.loads(receipt_path.read_text())
    assert receipt["status"] == controller.RECEIPT_PASS
    assert receipt["stale_rollback_rejected"] is True
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]


def test_full_proof_automatically_rolls_back_without_touching_witness(tmp_path):
    root, plan, original, _candidate, protected = _sandbox(tmp_path, duration=1)
    protected_before = protected.read_bytes()

    receipt = controller.prove(root, "plan.json", timeout_seconds=5)

    assert receipt["status"] == controller.RECEIPT_PASS
    assert receipt["automatic_rollback"] is True
    assert receipt["stale_rollback_rejected"] is True
    assert receipt["live_unchanged"] is True
    assert receipt["acceptance_event"] is False
    assert receipt["p_series_eligible"] is False
    assert receipt["promotion_authorized"] is False
    assert protected.read_bytes() == protected_before
    for name, path in _targets(root, plan).items():
        assert path.read_bytes() == original[name]


def test_controller_subprocess_can_only_spawn_its_own_monitor():
    tree = ast.parse(Path(controller.__file__).read_text(encoding="utf-8"))
    subprocess_calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "subprocess"
    }
    assert subprocess_calls == {"Popen"}
