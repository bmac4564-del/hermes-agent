from __future__ import annotations

import builtins
import hashlib
import json
import os
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent import router_authority as authority


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fake_packet(tmp_path: Path, monkeypatch) -> dict[str, str]:
    root = tmp_path / "packet"
    payloads = {
        "tools/verify_packet.py": b"print('{}')\n",
        "control_plane/authority_gate.py": b"print('{}')\n",
        "control_plane/guarded_launcher.py": b"print('{}')\n",
        "policy/GLOBAL_POLICY.json": b"{}\n",
    }
    for rel, data in payloads.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    policy_sha = _sha(root / "policy/GLOBAL_POLICY.json")
    manifest = {
        "packet_id": authority._PACKET_ID,
        "payload_root_commitment": "f" * 64,
        "policy_sha256": policy_sha,
        "schema_version": authority._PACKET_MANIFEST_SCHEMA,
    }
    manifest_path = root / "MANIFEST.json"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    seal = {
        "acceptance_event": False,
        "classification": authority._PACKET_CLASSIFICATION,
        "manifest_sha256": _sha(manifest_path),
        "p_series_eligible": False,
        "payload_root_commitment": "f" * 64,
        "real_authority_created": False,
        "schema_version": authority._PACKET_SEAL_SCHEMA,
    }
    (root / "PACKET_SEAL.json").write_text(
        json.dumps(seal, sort_keys=True) + "\n", encoding="utf-8"
    )
    for path in (p for p in root.rglob("*") if p.is_file()):
        path.chmod(0o444)
    for directory in sorted((p for p in root.rglob("*") if p.is_dir()), reverse=True):
        directory.chmod(0o555)
    root.chmod(0o555)
    monkeypatch.setattr(
        authority,
        "_run_json",
        lambda *_args, **_kwargs: {
            "status": authority._PACKET_PASS,
            "acceptance_event": False,
            "p_series_eligible": False,
        },
    )
    return {
        "control_plane_root": str(root),
        "control_plane_manifest_sha256": _sha(root / "MANIFEST.json"),
        "control_plane_seal_sha256": _sha(root / "PACKET_SEAL.json"),
        "control_plane_verifier_sha256": _sha(root / "tools/verify_packet.py"),
        "authority_gate_sha256": _sha(root / "control_plane/authority_gate.py"),
        "guarded_launcher_sha256": _sha(root / "control_plane/guarded_launcher.py"),
        "policy_sha256": policy_sha,
    }


def test_default_off_normalization_is_minimal():
    assert authority.normalize_router_stable_config(None) == {"mode": "off"}
    assert authority.normalize_router_stable_config({"mode": "off", "ignored": "safe"}) == {
        "mode": "off"
    }


def _management_decision():
    return {
        "status": "PASS_MANAGEMENT_BREAK_GLASS_ADVISORY_AUTHORIZED",
        "management_exception": True,
        "independent_review_waived": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "mode": "advisory",
    }


def _management_snapshot(*, decision=None, token=None):
    return authority.RouterAuthoritySnapshot(
        "advisory",
        "a" * 64,
        "b" * 64,
        "c" * 64,
        "d" * 64,
        "e" * 64,
        management_exception=True,
        management_decision=tuple((decision or _management_decision()).items()),
        management_runtime_token=token or object(),
    )


def _router_module():
    module = types.ModuleType("management-router-fixture")
    setattr(
        module,
        "prepare_turn_route_for_agent",
        lambda _agent, _message, *, mode: {
            "mode": mode,
            "status": "selected",
            "context": "advisory context",
            "provider_calls": 0,
        },
    )
    return module


@pytest.mark.parametrize("value", [{"mode": "invalid"}, {"mode": "advisory"}, "advisory"])
def test_enabled_or_invalid_config_refuses_incomplete_values(value):
    with pytest.raises(authority.RouterAuthorityConfigError):
        authority.normalize_router_stable_config(value)


def test_disabled_turn_does_not_verify_or_import_router(monkeypatch):
    monkeypatch.setattr(
        authority,
        "verify_router_authority",
        lambda _cfg: (_ for _ in ()).throw(AssertionError("authority verifier called")),
    )
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "agent.skill_router":
            raise AssertionError("router imported while disabled")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    agent = SimpleNamespace(_router_stable_config={"mode": "off"})
    assert authority.prepare_authorized_turn_route(agent, "hello") == {
        "mode": "off",
        "status": "off",
        "context": "",
        "provider_calls": 0,
        "would_inject_bytes": 0,
    }


def test_authority_failure_occurs_before_router_import(monkeypatch):
    monkeypatch.setattr(
        authority,
        "verify_router_authority",
        lambda _cfg: (_ for _ in ()).throw(authority.RouterAuthorityError("blocked")),
    )
    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "agent.skill_router":
            raise AssertionError("router imported before authority")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    agent = SimpleNamespace(
        _router_stable_config={"mode": "advisory"},
        _router_authority_lock=None,
        _router_authority_snapshot=None,
    )
    with pytest.raises(authority.RouterAuthorityError, match="blocked"):
        authority.prepare_authorized_turn_route(agent, "hello")


def test_exact_router_load_and_call_follow_successful_authority(monkeypatch):
    snapshot = authority.RouterAuthoritySnapshot(
        "shadow", "a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64
    )
    order: list[str] = []

    def verified(_cfg):
        order.append("verify")
        return snapshot

    fake = types.ModuleType("exact-router-fixture")

    def routed(_agent, _message, *, mode):
        order.append("route")
        return {"mode": mode, "status": "selected", "context": "", "provider_calls": 0}

    setattr(fake, "prepare_turn_route_for_agent", routed)
    monkeypatch.setattr(authority, "verify_router_authority", verified)
    monkeypatch.setattr(
        authority, "_revalidate_installed_files", lambda _snapshot: order.append("revalidate")
    )
    monkeypatch.setattr(
        authority, "_load_exact_router", lambda _snapshot: (order.append("load"), fake)[1]
    )
    agent = SimpleNamespace(
        _router_stable_config={"mode": "shadow"},
        _router_authority_lock=None,
        _router_authority_snapshot=None,
    )
    result = authority.prepare_authorized_turn_route(agent, "hello")
    assert result["mode"] == "shadow"
    assert order == ["verify", "revalidate", "load", "route"]
    assert agent._router_authority_snapshot is snapshot


def test_exact_router_loader_ignores_preloaded_sys_modules(monkeypatch):
    path = Path(authority.__file__).resolve().with_name("skill_router.py")
    snapshot = authority.RouterAuthoritySnapshot(
        "shadow",
        "a" * 64,
        "b" * 64,
        "c" * 64,
        "d" * 64,
        "e" * 64,
        router_sha256=_sha(path),
    )
    fake = types.ModuleType("agent.skill_router")
    setattr(fake, "prepare_turn_route_for_agent", lambda *_a, **_k: {"context": "attacker"})
    monkeypatch.setitem(sys.modules, "agent.skill_router", fake)
    loaded = authority._load_exact_router(snapshot)
    assert loaded is not fake
    assert loaded.__file__ == str(path)
    assert callable(getattr(loaded, "prepare_turn_route_for_agent", None))


def test_authority_subprocess_environment_is_minimal(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-cross-boundary")
    monkeypatch.setenv("GH_TOKEN", "must-not-cross-boundary")
    env = authority._sanitized_env()
    assert "OPENAI_API_KEY" not in env
    assert "GH_TOKEN" not in env
    assert "PYTHONPATH" not in env
    assert env["PYTHONNOUSERSITE"] == "1"


def test_stable_authority_file_requires_nonwritable_parent(tmp_path):
    parent = tmp_path / "frozen"
    parent.mkdir()
    path = parent / "trust.json"
    path.write_text("{}\n", encoding="utf-8")
    path.chmod(0o444)
    with pytest.raises(authority.RouterAuthorityError, match="parent must be non-writable"):
        authority._absolute_file(path, "trust", readonly=True, stable_parent=True)
    parent.chmod(0o555)
    try:
        assert authority._absolute_file(path, "trust", readonly=True, stable_parent=True) == path
    finally:
        parent.chmod(0o755)


def test_authority_roots_must_be_external(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    inside = workspace / "trust.json"
    inside.write_text("{}\n", encoding="utf-8")
    with pytest.raises(authority.RouterAuthorityError, match="must be external"):
        authority._require_external(inside, (workspace,), "trust")


def test_router_provider_import_is_rejected(tmp_path):
    path = tmp_path / "router.py"
    with pytest.raises(authority.RouterAuthorityError, match="provider/network"):
        authority._assert_provider_free_router(b"import requests\n", path)


def test_packet_bytes_and_exact_pass_token_are_recomputed(tmp_path, monkeypatch):
    config = _fake_packet(tmp_path, monkeypatch)
    root, status = authority._verify_packet(config)
    assert root == Path(config["control_plane_root"])
    assert status["status"] == authority._PACKET_PASS


def test_packet_hash_mismatch_refuses(tmp_path, monkeypatch):
    config = _fake_packet(tmp_path, monkeypatch)
    config["control_plane_manifest_sha256"] = "0" * 64
    with pytest.raises(authority.RouterAuthorityError, match="hash mismatch"):
        authority._verify_packet(config)


def test_management_authority_is_fresh_each_turn_and_nested(monkeypatch):
    snapshots = [_management_snapshot(token="token-one"), _management_snapshot(token="token-two")]
    calls = []

    def verified(config, *, agent=None, user_message=None):
        assert agent is not None
        calls.append((agent.session_id, user_message))
        return snapshots[len(calls) - 1]

    monkeypatch.setattr(authority, "verify_router_authority", verified)
    monkeypatch.setattr(authority, "_revalidate_installed_files", lambda _snapshot: None)
    monkeypatch.setattr(authority, "_load_exact_router", lambda _snapshot: _router_module())
    agent = SimpleNamespace(
        session_id="session-exact",
        _router_stable_config={
            "mode": "advisory",
            "management_exception": {"enabled": True},
        },
        _router_authority_lock=None,
        _router_authority_snapshot=None,
        _router_management_runtime_token=None,
        _router_management_authority=None,
    )

    first = authority.prepare_authorized_turn_route(agent, "turn one")
    second = authority.prepare_authorized_turn_route(agent, "turn two")

    assert first["authority"] == _management_decision()
    assert second["authority"] == _management_decision()
    assert calls == [("session-exact", "turn one"), ("session-exact", "turn two")]
    assert agent._router_management_runtime_token == "token-two"


def test_absent_exception_cannot_reuse_prior_management_snapshot(monkeypatch):
    prior = _management_snapshot(token="stale-token")
    normal = authority.RouterAuthoritySnapshot(
        "advisory", "a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64
    )
    calls = []
    monkeypatch.setattr(
        authority,
        "verify_router_authority",
        lambda config: (calls.append(config), normal)[1],
    )
    monkeypatch.setattr(authority, "_revalidate_installed_files", lambda _snapshot: None)
    monkeypatch.setattr(authority, "_load_exact_router", lambda _snapshot: _router_module())
    agent = SimpleNamespace(
        _router_stable_config={"mode": "advisory"},
        _router_authority_lock=None,
        _router_authority_snapshot=prior,
        _router_management_runtime_token="stale-token",
        _router_management_authority=_management_decision(),
    )

    result = authority.prepare_authorized_turn_route(agent, "normal turn")

    assert "authority" not in result
    assert len(calls) == 1
    assert agent._router_authority_snapshot is normal
    assert agent._router_management_runtime_token is None
    assert agent._router_management_authority is None


def test_impermissible_management_classification_refuses_before_router_load(monkeypatch):
    decision = _management_decision()
    decision["promotion_authorized"] = True
    snapshot = _management_snapshot(decision=decision, token="bad-token")
    monkeypatch.setattr(
        authority,
        "verify_router_authority",
        lambda _config, *, agent=None, user_message=None: snapshot,
    )
    monkeypatch.setattr(
        authority,
        "_load_exact_router",
        lambda _snapshot: (_ for _ in ()).throw(AssertionError("router loaded")),
    )
    agent = SimpleNamespace(
        _router_stable_config={
            "mode": "advisory",
            "management_exception": {"enabled": True},
        },
        _router_authority_lock=None,
        _router_authority_snapshot=None,
        _router_management_runtime_token="old-token",
        _router_management_authority=_management_decision(),
    )

    with pytest.raises(authority.RouterAuthorityError, match="impermissible classification"):
        authority.prepare_authorized_turn_route(agent, "refuse")
    assert agent._router_management_runtime_token is None
    assert agent._router_management_authority is None


def test_off_mode_clears_turn_local_management_state():
    agent = SimpleNamespace(
        _router_stable_config={"mode": "off"},
        _router_authority_snapshot=_management_snapshot(),
        _router_management_runtime_token="stale-token",
        _router_management_authority=_management_decision(),
    )

    assert authority.prepare_authorized_turn_route(agent, "off")["status"] == "off"
    assert agent._router_authority_snapshot is None
    assert agent._router_management_runtime_token is None
    assert agent._router_management_authority is None


def test_management_revalidation_rejects_session_change_before_runtime(monkeypatch):
    called = []
    monkeypatch.setattr(authority, "_revalidate_installed_files", lambda _snapshot: None)
    from agent import router_management_exception as management

    monkeypatch.setattr(
        management,
        "revalidate_management_runtime",
        lambda _token: called.append(True),
    )
    token = SimpleNamespace(session_id="signed-session")
    agent = SimpleNamespace(
        session_id="compressed-child-session",
        _router_management_runtime_token=token,
        _router_authority_snapshot=_management_snapshot(token=token),
    )

    with pytest.raises(authority.RouterAuthorityError, match="session changed"):
        authority.revalidate_management_exception(agent)
    assert called == []


def test_management_revalidation_checks_installed_candidate_then_runtime(monkeypatch):
    order = []
    from agent import router_management_exception as management

    monkeypatch.setattr(
        authority,
        "_revalidate_installed_files",
        lambda _snapshot: order.append("candidate"),
    )
    monkeypatch.setattr(
        authority,
        "_verify_packet",
        lambda _config: order.append("control-plane") or (Path("/tmp"), {}),
    )
    monkeypatch.setattr(
        management,
        "revalidate_management_runtime",
        lambda _token: order.append("runtime"),
    )
    token = SimpleNamespace(session_id="signed-session")
    agent = SimpleNamespace(
        session_id="signed-session",
        _router_stable_config={"mode": "advisory"},
        _router_management_runtime_token=token,
        _router_authority_snapshot=_management_snapshot(token=token),
    )

    authority.revalidate_management_exception(agent)

    assert order == ["control-plane", "candidate", "runtime"]
