from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from importlib.machinery import SourceFileLoader
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
INSTALLER = TOOLS / "install_kcp_wrappers.sh"
AUTHORITY_SRC = TOOLS / "agent_retrieval_authority.py"
GRAPH_QUERY_SRC = TOOLS / "agent_graph_query.sh"
GATE_DOCTOR_SRC = TOOLS / "agent_query_gate_doctor.sh"
BASH_SOURCES = [GRAPH_QUERY_SRC, GATE_DOCTOR_SRC]
MARKER = "GRAPH_UNAVAILABLE_STALE_OR_UNPROVEN"
# (tracked source filename, installed command name)
TABLE = [
    ("agent_retrieval_authority.py", "agent-retrieval-authority"),
    ("agent_graph_query.sh", "agent-graph-query"),
    ("agent_query_gate_doctor.sh", "agent-query-gate-doctor"),
]


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def test_tracked_bash_sources_exist():
    for src in BASH_SOURCES:
        assert src.is_file(), f"missing tracked source: {src}"
        assert src.read_text(encoding="utf-8").startswith("#!/usr/bin/env bash")


def test_tracked_sources_fail_closed_marker_and_delegate():
    for src in BASH_SOURCES:
        text = src.read_text(encoding="utf-8")
        assert MARKER in text, f"{src} must reference the fail-closed marker"
        assert "agent-retrieval-authority" in text, f"{src} must delegate to the authority wrapper"


def test_tracked_sources_introduce_no_raw_graph_json_read():
    # The shims may name $GRAPHIFY_GRAPH_JSON / match a path pattern, but must never
    # directly READ graph.json content (no cat/redirection) — that would be a raw bypass.
    bad = re.compile(r"(?:cat|<)\s+\S*graph\.json")
    for src in BASH_SOURCES:
        text = src.read_text(encoding="utf-8")
        assert not bad.search(text), f"{src} appears to read graph.json directly (raw bypass)"


def test_tracked_bash_sources_pass_syntax_check():
    for src in BASH_SOURCES:
        proc = subprocess.run(["bash", "-n", str(src)], text=True, capture_output=True)
        assert proc.returncode == 0, f"bash -n failed for {src}: {proc.stderr}"


def test_installer_covers_three_commands_and_modes():
    text = INSTALLER.read_text(encoding="utf-8")
    for _src, target in TABLE:
        assert target in text, f"installer must cover {target}"
    for token in ("--check", "--install", "--sandbox-root", "--yes"):
        assert token in text, f"installer must support {token}"
    assert "cp -p" in text
    assert ".bak." in text, "installer must back up before overwrite"
    assert "mv -fT" in text, "installer must use same-dir temp file plus atomic rename"
    assert "refusing symlink target" in text, "installer must reject existing symlink targets"
    assert "backup hash mismatch" in text, "installer must verify backups before overwrite"
    assert "CANONICAL_SOURCE_TRACKED = True" in text, "installer must check python marker"


def test_installer_is_non_mutating_by_default():
    text = INSTALLER.read_text(encoding="utf-8")
    assert 'mode="--check"' in text, "default mode must be --check"


def test_sandbox_install_creates_all_three_matching(tmp_path):
    sandbox = tmp_path / "sandbox-bin"
    proc = subprocess.run(
        ["bash", str(INSTALLER), "--sandbox-root", str(sandbox)],
        text=True, capture_output=True,
    )
    assert proc.returncode == 0, f"sandbox install failed: {proc.stdout}\n{proc.stderr}"
    for src_name, target in TABLE:
        installed = sandbox / target
        assert installed.is_file(), f"sandbox missing {target}"
        assert _sha(installed) == _sha(TOOLS / src_name), f"sandbox hash mismatch for {target}"


def test_sandbox_check_reports_match_after_sandbox_install(tmp_path):
    sandbox = tmp_path / "sandbox-bin"
    subprocess.run(["bash", str(INSTALLER), "--sandbox-root", str(sandbox)],
                   text=True, capture_output=True, check=True)
    # A second --sandbox-root run is idempotent and all hashes still match.
    proc = subprocess.run(["bash", str(INSTALLER), "--sandbox-root", str(sandbox)],
                          text=True, capture_output=True)
    assert proc.returncode == 0
    assert proc.stdout.count("sandbox_installed") == 3


def test_sandbox_root_refuses_live_local_bin():
    proc = subprocess.run(
        ["bash", str(INSTALLER), "--sandbox-root", "/home/jeremy/.local/bin"],
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 64
    assert "refusing --sandbox-root inside live bin" in proc.stderr


def test_sandbox_root_refuses_path_below_live_local_bin():
    blocked = Path(f"/home/jeremy/.local/bin/kcp-wrapper-test-blocked-{os.getpid()}")
    assert not blocked.exists(), "test precondition: blocked path should not already exist"
    proc = subprocess.run(
        ["bash", str(INSTALLER), "--sandbox-root", str(blocked)],
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 64
    assert "refusing --sandbox-root inside live bin" in proc.stderr
    assert not blocked.exists(), "installer must reject before creating a live-bin child"


def test_sandbox_install_refuses_existing_symlink_target(tmp_path):
    sandbox = tmp_path / "sandbox-bin"
    sandbox.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    (sandbox / "agent-graph-query").symlink_to(victim)

    proc = subprocess.run(
        ["bash", str(INSTALLER), "--sandbox-root", str(sandbox)],
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 66
    assert "refusing symlink target" in proc.stderr
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"


def test_graph_query_shim_fails_closed_without_authority_sibling(tmp_path):
    # Copy ONLY the graph-query shim into a lone dir (no agent-retrieval-authority sibling).
    lone = tmp_path / "lone-bin"
    lone.mkdir()
    shim = lone / "agent-graph-query"
    shutil.copy2(GRAPH_QUERY_SRC, shim)
    shim.chmod(0o755)
    proc = subprocess.run([str(shim), "--require-authoritative", "test query"],
                          text=True, capture_output=True)
    assert proc.returncode != 0, "shim must fail closed when authority sibling is absent"
    assert MARKER in (proc.stdout + proc.stderr)


def test_authority_query_parser_defines_timeout_and_reaches_subprocess(monkeypatch):
    loader = SourceFileLoader("agent_retrieval_authority_under_test", str(AUTHORITY_SRC))
    spec = importlib.util.spec_from_loader("agent_retrieval_authority_under_test", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)

    captured: dict[str, object] = {}

    def fake_proof_check():
        return True, [], {
            "marker": module.AUTHORITY_PROVEN_MARKER,
            "graph_path": "/tmp/graph.json",
            "manifest_hash": "fixture",
            "generated_at": "fixture",
        }

    def fake_run(command, *, check, env, timeout):
        captured["command"] = command
        captured["check"] = check
        captured["env"] = env
        captured["timeout"] = timeout

        class Result:
            returncode = 0

        return Result()

    monkeypatch.setattr(module, "proof_check", fake_proof_check)
    monkeypatch.setattr(module, "graphify_executable_path", lambda: "/bin/true")
    monkeypatch.setattr(module, "graphify_runtime_env", lambda: os.environ.copy())
    monkeypatch.setattr(module.subprocess, "run", fake_run)

    rc = module.main(["query", "--budget", "17", "--timeout", "9", "fixture query"])

    assert rc == 0
    assert captured["timeout"] == 9
    assert captured["command"] == [
        "/bin/true",
        "query",
        "fixture query",
        "--graph",
        "/tmp/graph.json",
        "--budget",
        "17",
    ]
