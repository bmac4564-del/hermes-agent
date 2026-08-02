from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "router_stable_build.py"
SHA = "a" * 64


def _load_module():
    spec = importlib.util.spec_from_file_location("router_stable_build_test", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_build_wrapper_execs_only_immutable_guarded_launcher(monkeypatch, tmp_path):
    module = _load_module()
    packet = tmp_path / "packet"
    (packet / "control_plane").mkdir(parents=True)
    guarded = packet / "control_plane" / "guarded_launcher.py"
    guarded.write_text("# fixture\n", encoding="utf-8")
    witness = tmp_path / "witness"
    witness.write_text("fixture-key-path-only", encoding="utf-8")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bundle = workspace / "AUTHORITY_BUNDLE.json"
    bundle.write_text("{}\n", encoding="utf-8")
    trust = tmp_path / "trust.json"
    trust.write_text("{}\n", encoding="utf-8")
    signers = tmp_path / "allowed_signers"
    signers.write_text("fixture\n", encoding="utf-8")

    verified: list[dict[str, str]] = []

    def fake_verify(cfg):
        verified.append(cfg)
        return packet, {"status": "PASS"}

    monkeypatch.setattr(module, "_ensure_isolated", lambda: None)
    monkeypatch.setattr(
        module,
        "_load_authority_functions",
        lambda: (fake_verify, module._minimal_env),
    )
    captured: dict[str, object] = {}

    def fake_execve(executable, argv, env):
        captured.update(executable=executable, argv=argv, env=env)
        raise RuntimeError("exec intercepted")

    monkeypatch.setattr(os, "execve", fake_execve)
    argv = [
        str(MODULE_PATH),
        "--control-plane-root",
        str(packet),
        "--control-plane-manifest-sha256",
        SHA,
        "--control-plane-seal-sha256",
        SHA,
        "--control-plane-verifier-sha256",
        SHA,
        "--authority-gate-sha256",
        SHA,
        "--guarded-launcher-sha256",
        SHA,
        "--policy-sha256",
        SHA,
        "--workspace",
        str(workspace),
        "--bundle",
        str(bundle),
        "--trust-root",
        str(trust),
        "--trust-root-sha256",
        SHA,
        "--allowed-signers",
        str(signers),
        "--allowed-signers-sha256",
        SHA,
        "--witness-key",
        str(witness),
        "--verify-only",
    ]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(RuntimeError, match="exec intercepted"):
        module.main()

    assert len(verified) == 1
    exec_argv = captured["argv"]
    assert isinstance(exec_argv, list)
    assert exec_argv[0] == sys.executable
    assert exec_argv[1:3] == ["-I", "-B"]
    assert exec_argv[3] == str(guarded)
    assert "--verify-only" in exec_argv
    assert "--workspace" in exec_argv
    assert str(workspace) in exec_argv
    assert captured["executable"] == sys.executable
    exec_env = cast(dict[str, str], captured["env"])
    assert exec_env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert "PYTHONPATH" not in exec_env
    assert "OPENAI_API_KEY" not in exec_env


def test_build_wrapper_is_self_starting_outside_repo(tmp_path):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, str(MODULE_PATH), "--help"],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "--control-plane-root" in result.stdout
