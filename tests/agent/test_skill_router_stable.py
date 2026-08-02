"""RED contracts for the provider-free Hermes Router Stable candidate."""

from __future__ import annotations

import os
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from agent.skill_router import (
    MAX_CONTEXT_BYTES,
    clear_router_cache,
    get_router_mode,
    prepare_turn_route,
    prepare_turn_route_for_agent,
    route_skills,
)


def _frontmatter_lines(
    *,
    name: str,
    description: str,
    tags: tuple[str, ...] = (),
    platforms: tuple[str, ...] = ("linux", "macos", "windows"),
    requires_toolsets: tuple[str, ...] = (),
    requires_tools: tuple[str, ...] = (),
    fallback_for_toolsets: tuple[str, ...] = (),
    env_vars: tuple[str, ...] = (),
    commands: tuple[str, ...] = (),
) -> list[str]:
    lines = [
        "---",
        f"name: {name}",
        f"description: {description}",
        "platforms: [" + ", ".join(platforms) + "]",
    ]
    if env_vars or commands:
        lines.append("prerequisites:")
        if env_vars:
            lines.append("  env_vars: [" + ", ".join(env_vars) + "]")
        if commands:
            lines.append("  commands: [" + ", ".join(commands) + "]")
    lines.extend(["metadata:", "  hermes:"])
    lines.append("    tags: [" + ", ".join(tags) + "]")
    lines.append("    requires_toolsets: [" + ", ".join(requires_toolsets) + "]")
    lines.append("    requires_tools: [" + ", ".join(requires_tools) + "]")
    lines.append(
        "    fallback_for_toolsets: [" + ", ".join(fallback_for_toolsets) + "]"
    )
    lines.append("---")
    return lines


def _write_skill(
    home: Path,
    rel: str,
    *,
    name: str,
    description: str = "Focused test skill.",
    body: str = "BODY-MUST-NOT-BE-READ",
    tags: tuple[str, ...] = (),
    platforms: tuple[str, ...] = ("linux", "macos", "windows"),
    requires_toolsets: tuple[str, ...] = (),
    requires_tools: tuple[str, ...] = (),
    fallback_for_toolsets: tuple[str, ...] = (),
    env_vars: tuple[str, ...] = (),
    commands: tuple[str, ...] = (),
) -> Path:
    path = home / "skills" / rel / "SKILL.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = _frontmatter_lines(
        name=name,
        description=description,
        tags=tags,
        platforms=platforms,
        requires_toolsets=requires_toolsets,
        requires_tools=requires_tools,
        fallback_for_toolsets=fallback_for_toolsets,
        env_vars=env_vars,
        commands=commands,
    )
    path.write_text("\n".join(lines) + "\n" + body + "\n", encoding="utf-8")
    return path


def _clear_raw_config_caches() -> None:
    from hermes_cli import config as config_module

    config_module._RAW_CONFIG_CACHE.clear()
    config_module._LOAD_CONFIG_CACHE.clear()


def _write_config(home: Path, text: str) -> None:
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yaml").write_text(text, encoding="utf-8")
    # mtime changes can be too fine-grained on some filesystems; cache reset is
    # explicit here because this test is about mode parsing, not stat semantics.
    _clear_raw_config_caches()


@pytest.fixture(autouse=True)
def _isolate_router(monkeypatch, tmp_path):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("HERMES_PLATFORM", raising=False)
    monkeypatch.delenv("HERMES_SESSION_PLATFORM", raising=False)
    clear_router_cache()
    from agent.skill_utils import _external_dirs_cache_clear

    _external_dirs_cache_clear()
    _clear_raw_config_caches()
    yield
    clear_router_cache()
    _external_dirs_cache_clear()
    _clear_raw_config_caches()


def test_router_mode_defaults_off_and_invalid_values_fail_closed(tmp_path, monkeypatch):
    assert get_router_mode() == "off"

    _write_config(tmp_path, "skills:\n  router:\n    mode: shadow\n")
    assert get_router_mode() == "shadow"

    _write_config(tmp_path, "skills:\n  router:\n    mode: advisory\n")
    assert get_router_mode() == "advisory"

    monkeypatch.setenv("HERMES_IGNORE_USER_CONFIG", "1")
    assert get_router_mode() == "off"
    monkeypatch.delenv("HERMES_IGNORE_USER_CONFIG")

    _write_config(tmp_path, "skills:\n  router:\n    mode: automatic\n")
    assert get_router_mode() == "off"


def test_exact_name_wins_but_body_only_terms_never_route(tmp_path):
    _write_skill(
        tmp_path,
        "devops/docker-management",
        name="docker-management",
        description="Manage Docker containers.",
        tags=("docker", "containers"),
        body="ULTRA_SECRET_BODY_TERM should never enter the router index",
    )
    exact = route_skills("use docker-management", available_toolsets={"terminal"})
    assert exact["status"] == "selected"
    assert exact["selected"][0]["load_id"] == "devops/docker-management"
    assert exact["selected"][0]["match"] == "exact_name"

    body_only = route_skills("ULTRA_SECRET_BODY_TERM")
    assert body_only["status"] == "abstain"
    assert body_only["selected"] == []


def test_router_never_uses_full_text_reader_for_skill_files(monkeypatch, tmp_path):
    _write_skill(
        tmp_path,
        "devops/docker-management",
        name="docker-management",
        tags=("docker", "containers"),
        body="x" * 200_000,
    )
    original = Path.read_text

    def guarded_read_text(path, *args, **kwargs):
        if Path(path).name == "SKILL.md":
            raise AssertionError("router attempted a full SKILL.md read")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded_read_text)
    result = route_skills("docker-management")
    assert result["selected"][0]["load_id"] == "devops/docker-management"


def test_router_read_stops_at_closing_frontmatter_fence(monkeypatch, tmp_path):
    path = _write_skill(
        tmp_path,
        "devops/docker-management",
        name="docker-management",
        tags=("docker", "containers"),
        body="Z" * 200_000,
    )
    raw = path.read_bytes()
    fence_end = raw.index(b"\n---\n", 4) + len(b"\n---\n")
    real_open = open
    max_offsets: list[int] = []

    class _TrackedBinary:
        def __init__(self, handle):
            self._handle = handle

        def __enter__(self):
            self._handle.__enter__()
            return self

        def __exit__(self, *args):
            return self._handle.__exit__(*args)

        def readline(self, size=-1):
            data = self._handle.readline(size)
            max_offsets.append(self._handle.tell())
            return data

        def __getattr__(self, name):
            return getattr(self._handle, name)

    def tracked_open(file, mode="r", *args, **kwargs):
        handle = real_open(file, mode, *args, **kwargs)
        if Path(file) == path and mode == "rb":
            return _TrackedBinary(handle)
        return handle

    monkeypatch.setattr("builtins.open", tracked_open)
    result = route_skills("docker-management")
    assert result["selected"][0]["load_id"] == "devops/docker-management"
    assert max(max_offsets) == fence_end


def test_result_and_context_are_bounded_nonduplicated_and_nonleaking(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("ROUTER_TEST_SECRET", "super-secret-value")
    for idx in range(9):
        _write_skill(
            tmp_path,
            f"release/release-gate-{idx}",
            name=f"release-gate-{idx}",
            description="Release sandbox rollback verification.",
            tags=("release", "sandbox", "rollback"),
            body=f"BODY-SECRET-{idx} /absolute/private/path/{idx}",
            env_vars=("ROUTER_TEST_SECRET",),
        )

    result = route_skills("release sandbox rollback")
    assert len(result["selected"]) <= 3
    assert len(result["skipped"]) <= 2
    assert "candidates" not in result
    assert "task" not in result
    assert len(result["context"].encode("utf-8")) <= MAX_CONTEXT_BYTES <= 2048

    rendered = result["context"]
    forbidden = (
        "release sandbox rollback",
        "ROUTER_TEST_SECRET",
        "super-secret-value",
        "BODY-SECRET",
        "/absolute/",
        str(tmp_path),
    )
    assert all(value not in rendered for value in forbidden)
    assert all(set(item) == {"load_id", "score", "ready", "match"} for item in result["selected"])
    assert all(set(item) == {"load_id", "score", "ready", "match"} for item in result["skipped"])


def test_disabled_platform_and_toolset_filters_match_offer_semantics(
    monkeypatch, tmp_path
):
    _write_skill(
        tmp_path,
        "devops/visible-terminal",
        name="visible-terminal",
        tags=("visible", "terminal"),
        requires_toolsets=("terminal",),
    )
    _write_skill(
        tmp_path,
        "devops/hidden-toolset",
        name="hidden-toolset",
        tags=("hidden", "toolset"),
        requires_toolsets=("browser",),
    )
    _write_skill(
        tmp_path,
        "apple/mac-only",
        name="mac-only",
        tags=("mac", "only"),
        platforms=("macos",),
    )
    _write_skill(
        tmp_path,
        "devops/disabled-one",
        name="disabled-one",
        tags=("disabled", "one"),
    )
    _write_config(
        tmp_path,
        "skills:\n  disabled: [disabled-one]\n  router:\n    mode: advisory\n",
    )

    result = route_skills(
        "visible terminal hidden toolset mac only disabled one",
        available_toolsets={"terminal"},
        platform="cli",
    )
    ids = {item["load_id"] for item in result["selected"] + result["skipped"]}
    assert "devops/visible-terminal" in ids
    assert "devops/hidden-toolset" not in ids
    assert "apple/mac-only" not in ids
    assert "devops/disabled-one" not in ids


def test_agent_toolsets_are_derived_from_effective_tool_registry(tmp_path):
    _write_skill(
        tmp_path,
        "devops/terminal-required",
        name="terminal-required",
        tags=("terminal", "required"),
        requires_toolsets=("terminal",),
    )
    _write_config(tmp_path, "skills:\n  router:\n    mode: advisory\n")
    agent = SimpleNamespace(
        api_mode="chat_completions",
        enabled_toolsets=["safe"],
        valid_tool_names={"terminal", "skills_list", "skill_view"},
        platform="cli",
    )
    with patch(
        "tools.registry.registry.get_toolset_for_tool",
        side_effect=lambda name: "terminal" if name == "terminal" else None,
    ):
        result = prepare_turn_route_for_agent(agent, "terminal-required")
    assert result["status"] == "selected"
    assert result["selected"][0]["load_id"] == "devops/terminal-required"


def test_empty_effective_toolsets_do_not_fall_back_to_raw_composite(tmp_path):
    _write_skill(
        tmp_path,
        "research/web-required",
        name="web-required",
        tags=("web", "required"),
        requires_toolsets=("web",),
    )
    _write_config(tmp_path, "skills:\n  router:\n    mode: advisory\n")
    agent = SimpleNamespace(
        api_mode="chat_completions",
        enabled_toolsets=["web"],
        valid_tool_names={"skills_list", "skill_view"},
        platform="cli",
    )
    with patch("tools.registry.registry.get_toolset_for_tool", return_value=None):
        result = prepare_turn_route_for_agent(agent, "web-required")
    assert result["status"] == "abstain"


def test_agent_without_native_skill_tools_bypasses_router(tmp_path):
    _write_skill(tmp_path, "general/alpha", name="alpha", tags=("alpha",))
    _write_config(tmp_path, "skills:\n  router:\n    mode: advisory\n")
    agent = SimpleNamespace(
        api_mode="chat_completions",
        enabled_toolsets=["terminal"],
        valid_tool_names={"terminal"},
        platform="cli",
    )
    result = prepare_turn_route_for_agent(agent, "alpha")
    assert result["status"] == "skill_tools_bypass"
    assert result["context"] == ""


def test_fallback_skill_is_hidden_when_primary_toolset_exists(tmp_path):
    _write_skill(
        tmp_path,
        "research/fallback-search",
        name="fallback-search",
        tags=("search",),
        fallback_for_toolsets=("web",),
    )
    no_web = route_skills("fallback search", available_toolsets=set())
    assert no_web["selected"][0]["load_id"] == "research/fallback-search"

    with_web = route_skills("fallback search", available_toolsets={"web"})
    assert with_web["status"] == "abstain"


def test_readiness_uses_declared_prerequisites_without_exposing_details(
    monkeypatch, tmp_path
):
    monkeypatch.delenv("ROUTER_REQUIRED_TOKEN", raising=False)
    _write_skill(
        tmp_path,
        "productivity/credentialed",
        name="credentialed",
        tags=("credentialed",),
        env_vars=("ROUTER_REQUIRED_TOKEN",),
    )
    missing = route_skills("credentialed")
    assert missing["selected"][0]["ready"] is False
    assert "ROUTER_REQUIRED_TOKEN" not in missing["context"]

    monkeypatch.setenv("ROUTER_REQUIRED_TOKEN", "present-but-never-rendered")
    clear_router_cache()
    ready = route_skills("credentialed")
    assert ready["selected"][0]["ready"] is True
    assert "present-but-never-rendered" not in ready["context"]


def test_readiness_uses_profile_env_without_exposing_value(monkeypatch, tmp_path):
    monkeypatch.delenv("PROFILE_ONLY_TOKEN", raising=False)
    (tmp_path / ".env").write_text(
        "PROFILE_ONLY_TOKEN=persisted-but-never-rendered\n",
        encoding="utf-8",
    )
    _write_skill(
        tmp_path,
        "productivity/scoped-credential",
        name="scoped-credential",
        tags=("scoped", "credential"),
        env_vars=("PROFILE_ONLY_TOKEN",),
    )
    ready = route_skills("scoped-credential")
    assert ready["selected"][0]["ready"] is True
    assert "PROFILE_ONLY_TOKEN" not in ready["context"]
    assert "persisted-but-never-rendered" not in ready["context"]


def test_modern_required_environment_metadata_affects_readiness(monkeypatch, tmp_path):
    monkeypatch.delenv("MODERN_REQUIRED_TOKEN", raising=False)

    path = tmp_path / "skills" / "productivity" / "modern" / "SKILL.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "---\n"
        "name: modern\n"
        "description: Modern metadata readiness.\n"
        "required_environment_variables:\n"
        "  - name: MODERN_REQUIRED_TOKEN\n"
        "metadata:\n"
        "  hermes:\n"
        "    tags: [modern, readiness]\n"
        "---\n"
        "BODY-MUST-NOT-BE-READ\n",
        encoding="utf-8",
    )
    result = route_skills("modern readiness")
    assert result["selected"][0]["ready"] is False
    assert "MODERN_REQUIRED_TOKEN" not in result["context"]


def test_catalog_revision_invalidates_when_skill_set_changes(tmp_path):
    _write_skill(tmp_path, "general/alpha", name="alpha", tags=("alpha",))
    first = route_skills("alpha")
    first_revision = first["revision"]

    _write_skill(tmp_path, "general/bravo", name="bravo", tags=("bravo",))
    second = route_skills("bravo")
    assert second["revision"] != first_revision
    assert second["selected"][0]["load_id"] == "general/bravo"


def test_catalog_revision_detects_same_size_preserved_mtime_edit(tmp_path):
    path = _write_skill(
        tmp_path,
        "general/mutable",
        name="mutable",
        tags=("alpha",),
    )
    first = route_skills("alpha")
    before = path.stat()
    original = path.read_text(encoding="utf-8")
    time.sleep(0.01)
    changed = original.replace("alpha", "bravo")
    assert len(changed.encode("utf-8")) == len(original.encode("utf-8"))
    path.write_text(changed, encoding="utf-8")
    os.chmod(path, 0o640)
    os.chmod(path, 0o644)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

    second = route_skills("bravo")
    assert second["revision"] != first["revision"]
    assert second["selected"][0]["load_id"] == "general/mutable"


def test_catalog_cache_is_profile_scoped(monkeypatch, tmp_path):
    home_a = tmp_path / "profile-a"
    home_b = tmp_path / "profile-b"
    _write_skill(home_a, "general/alpha", name="alpha", tags=("alpha",))
    _write_skill(home_b, "general/bravo", name="bravo", tags=("bravo",))

    monkeypatch.setenv("HERMES_HOME", str(home_a))
    a = route_skills("alpha")
    monkeypatch.setenv("HERMES_HOME", str(home_b))
    b = route_skills("bravo")

    assert a["selected"][0]["load_id"] == "general/alpha"
    assert b["selected"][0]["load_id"] == "general/bravo"
    assert a["revision"] != b["revision"]


def test_catalog_cache_is_context_local_profile_scoped(tmp_path):
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override

    home_a = tmp_path / "context-a"
    home_b = tmp_path / "context-b"
    path_a = _write_skill(home_a, "general/shared", name="alpha", tags=("alpha",))
    path_b = _write_skill(home_b, "general/shared", name="bravo", tags=("bravo",))
    assert path_a.stat().st_size == path_b.stat().st_size
    fixed_ns = 1_700_000_000_000_000_000
    os.utime(path_a, ns=(fixed_ns, fixed_ns))
    os.utime(path_b, ns=(fixed_ns, fixed_ns))

    token_a = set_hermes_home_override(home_a)
    try:
        a = route_skills("alpha")
    finally:
        reset_hermes_home_override(token_a)
    token_b = set_hermes_home_override(home_b)
    try:
        b = route_skills("bravo")
    finally:
        reset_hermes_home_override(token_b)

    assert a["selected"][0]["load_id"] == "general/shared"
    assert b["selected"][0]["load_id"] == "general/shared"
    assert a["revision"] != b["revision"]


def test_duplicate_load_ids_across_roots_are_deduplicated(monkeypatch, tmp_path):
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    _write_skill(root_a, "shared/tool", name="alpha-tool", tags=("alpha",))
    _write_skill(root_b, "shared/tool", name="bravo-tool", tags=("bravo",))
    monkeypatch.setattr(
        "agent.skill_router.get_all_skills_dirs", lambda: [root_a / "skills", root_b / "skills"]
    )
    result = route_skills("alpha bravo tool")
    items = result["selected"] + result["skipped"]
    ids = [item["load_id"] for item in items]
    assert ids.count("shared/tool") == 1


def test_turn_modes_explicit_precedence_and_zero_provider_calls(tmp_path):
    _write_skill(
        tmp_path,
        "devops/docker-management",
        name="docker-management",
        tags=("docker", "containers"),
    )

    off = prepare_turn_route(
        "manage docker containers", mode="off", available_toolsets={"terminal"}
    )
    assert off["status"] == "off"
    assert off["context"] == ""
    assert off["provider_calls"] == 0

    shadow = prepare_turn_route(
        "manage docker containers", mode="shadow", available_toolsets={"terminal"}
    )
    assert shadow["status"] == "selected"
    assert shadow["context"] == ""
    assert shadow["would_inject_bytes"] > 0
    assert shadow["provider_calls"] == 0

    advisory = prepare_turn_route(
        "manage docker containers", mode="advisory", available_toolsets={"terminal"}
    )
    assert advisory["status"] == "selected"
    assert advisory["context"].startswith("<skill-router-advisory")
    assert advisory["provider_calls"] == 0

    explicit = prepare_turn_route(
        "[IMPORTANT: The user has invoked the docker-management skill. "
        "The full skill content is loaded below.]\n...",
        mode="advisory",
        available_toolsets={"terminal"},
    )
    assert explicit["status"] == "explicit_skill_bypass"
    assert explicit["context"] == ""
    assert explicit["provider_calls"] == 0


def test_advisory_is_deterministic_for_identical_catalog_and_query(tmp_path):
    _write_skill(
        tmp_path,
        "devops/docker-management",
        name="docker-management",
        tags=("docker", "containers"),
    )
    first = prepare_turn_route("manage docker containers", mode="advisory")
    second = prepare_turn_route("manage docker containers", mode="advisory")
    assert first == second
