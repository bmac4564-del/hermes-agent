from __future__ import annotations

import ast
from pathlib import Path


SOURCE = Path("agent/conversation_loop.py")


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _calls(node: ast.AST, name: str) -> list[ast.Call]:
    return [
        child
        for child in ast.walk(node)
        if isinstance(child, ast.Call) and _call_name(child) == name
    ]


def _run_conversation() -> ast.FunctionDef:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    return next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "run_conversation"
    )


def test_turn_and_restore_scope_are_set_before_management_routing_boundary():
    function = _run_conversation()
    assignments = {
        target.attr: node.lineno
        for node in ast.walk(function)
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Attribute)
        and isinstance(target.value, ast.Name)
        and target.value.id == "agent"
        and target.attr
        in {"_current_turn_id", "_router_management_restored_session"}
    }
    prepare_line = _calls(function, "prepare_authorized_turn_route")[0].lineno

    assert assignments["_current_turn_id"] < prepare_line
    assert assignments["_router_management_restored_session"] < prepare_line


def test_every_provider_transport_call_has_an_immediate_final_revalidation():
    function = _run_conversation()
    performer = next(
        node
        for node in ast.walk(function)
        if isinstance(node, ast.FunctionDef) and node.name == "_perform_api_call"
    )

    first = performer.body[0]
    assert isinstance(first, ast.Expr)
    assert isinstance(first.value, ast.Call)
    assert _call_name(first.value) == "revalidate_management_exception"
    assert _calls(performer, "_interruptible_streaming_api_call")
    assert _calls(performer, "_interruptible_api_call")


def test_compression_codex_memory_plugins_outer_loop_and_retry_are_revalidated():
    function = _run_conversation()
    revalidation_lines = {
        call.lineno for call in _calls(function, "revalidate_management_exception")
    }
    assert len(revalidation_lines) >= 9

    compression_line = _calls(function, "_compress_context")[0].lineno
    codex_line = _calls(function, "_run_codex_app_server_turn")[0].lineno
    prefetch_line = _calls(function, "prefetch_all")[0].lineno
    assert any(compression_line - 3 <= line < compression_line for line in revalidation_lines)
    assert any(codex_line - 3 <= line < codex_line for line in revalidation_lines)
    assert any(prefetch_line - 5 <= line < prefetch_line for line in revalidation_lines)

    # Both the outer API iteration and its inner retry loop must contain a
    # direct revalidation in their body, not merely one outside the loop.
    guarded_whiles = 0
    for node in ast.walk(function):
        if not isinstance(node, ast.While):
            continue
        direct_calls = [
            statement.value
            for statement in node.body
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
        ]
        if any(_call_name(call) == "revalidate_management_exception" for call in direct_calls):
            guarded_whiles += 1
    assert guarded_whiles >= 2
