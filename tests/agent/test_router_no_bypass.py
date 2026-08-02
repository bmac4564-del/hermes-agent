from __future__ import annotations

import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ALLOWED_LAUNCHER_REFERENCES = {
    "agent/router_authority.py",
    "scripts/router_stable_build.py",
}


def _production_python_files():
    for root_name in ("agent", "hermes_cli", "scripts"):
        for path in (ROOT / root_name).rglob("*.py"):
            if "__pycache__" not in path.parts:
                yield path
    yield ROOT / "run_agent.py"


def test_skill_router_has_one_production_import_authority():
    importers: list[str] = []
    for path in _production_python_files():
        rel = path.relative_to(ROOT).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "agent.skill_router":
                importers.append(rel)
            elif isinstance(node, ast.Import):
                if any(alias.name == "agent.skill_router" for alias in node.names):
                    importers.append(rel)
    assert sorted(set(importers)) == []
    authority_source = (ROOT / "agent" / "router_authority.py").read_text(encoding="utf-8")
    assert "_load_exact_router" in authority_source
    assert 'compile(source, str(path), "exec"' in authority_source


def test_guarded_launcher_has_only_approved_production_references():
    references = {
        path.relative_to(ROOT).as_posix()
        for path in _production_python_files()
        if "guarded_launcher.py" in path.read_text(encoding="utf-8")
    }
    assert references == ALLOWED_LAUNCHER_REFERENCES


def test_conversation_loop_calls_only_authority_wrapper():
    path = ROOT / "agent" / "conversation_loop.py"
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text, filename=str(path))
    imported = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and node.module == "agent.router_authority"
        and any(alias.name == "prepare_authorized_turn_route" for alias in node.names)
    ]
    assert len(imported) == 1
    assert "prepare_turn_route_for_agent" not in text
    authority_position = text.index("_router_result = prepare_authorized_turn_route")
    compression_position = text.index("messages, active_system_prompt = agent._compress_context")
    plugin_position = text.index("_pre_results = _invoke_hook")
    assert authority_position < compression_position < plugin_position
    assert "current user message missing after preflight compression" in text


def test_agent_init_does_not_swallow_fail_closed_config_error():
    text = (ROOT / "agent" / "agent_init.py").read_text(encoding="utf-8")
    assert "except Exception as _config_error:" in text
    assert "isinstance(_config_error, FailClosedConfigError)" in text
    assert "if isinstance(_config_error, FailClosedConfigError):\n            raise" in text


def test_build_wrapper_never_uses_shell_or_direct_builder_dispatch():
    path = ROOT / "scripts" / "router_stable_build.py"
    text = path.read_text(encoding="utf-8")
    assert "shell=True" not in text
    assert "os.system" not in text
    assert "subprocess" not in text
    assert "os.execve" in text
    assert "guarded_launcher.py" in text
