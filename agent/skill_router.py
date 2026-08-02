"""Provider-free metadata router for Hermes progressive-disclosure skills.

Router Stable is deliberately not a model tool.  It runs once in the turn
prologue, before the first provider dispatch, and (in advisory mode) appends a
small list of load IDs to the API-only user-message sidecar.  The stable system
prompt, transcript content, ``skills_list`` and ``skill_view`` remain unchanged.

Only bounded YAML frontmatter is read.  Skill bodies are never indexed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any, Iterable

from hermes_constants import get_hermes_home
from agent.skill_utils import (
    extract_skill_conditions,
    get_all_skills_dirs,
    get_disabled_skill_names,
    iter_skill_index_files,
    parse_frontmatter,
    skill_matches_environment,
    skill_matches_platform,
)

ROUTER_NAME = "hermes-native-router-stable"
VALID_MODES = frozenset({"off", "shadow", "advisory"})
_EXPLICIT_SKILL_PREFIX = "[IMPORTANT: The user has invoked the "
MAX_SELECTED = 3
MAX_SKIPPED = 2
MAX_CONTEXT_BYTES = 2048
MAX_FRONTMATTER_BYTES = 64 * 1024
_CACHE_MAX = 8

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]*", re.IGNORECASE)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,96}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "do",
        "for",
        "from",
        "how",
        "i",
        "in",
        "is",
        "it",
        "me",
        "my",
        "of",
        "on",
        "or",
        "please",
        "the",
        "this",
        "to",
        "use",
        "want",
        "with",
        "you",
    }
)

_CATALOG_CACHE: "OrderedDict[str, tuple[dict[str, Any], ...]]" = OrderedDict()
_CATALOG_CACHE_LOCK = threading.Lock()


def _load_raw_config() -> dict[str, Any]:
    """Use the current Hermes profile-aware raw-config reader."""
    from hermes_cli.config import read_raw_config

    value = read_raw_config()
    return value if isinstance(value, dict) else {}


def clear_router_cache() -> None:
    """Drop the process-local metadata catalog cache."""
    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE.clear()


def _listify(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in re.split(r"[,\n]", value) if part.strip()]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray, dict)):
        return [str(part).strip() for part in value if str(part).strip()]
    text = str(value).strip()
    return [text] if text else []


def _metadata_hermes(frontmatter: dict[str, Any]) -> dict[str, Any]:
    metadata = frontmatter.get("metadata")
    if not isinstance(metadata, dict):
        return {}
    hermes = metadata.get("hermes")
    return hermes if isinstance(hermes, dict) else {}


def _read_frontmatter(skill_file: Path) -> dict[str, Any] | None:
    """Read only the bounded YAML frontmatter from *skill_file*.

    The file is opened unbuffered and consumed line-by-line through the closing
    ``---`` fence.  Content after that fence is never requested by the router.
    Oversized or malformed frontmatter is skipped rather than reading onward.
    """
    try:
        with open(skill_file, "rb", buffering=0) as handle:
            first = handle.readline(MAX_FRONTMATTER_BYTES + 1)
            if first.startswith(b"\xef\xbb\xbf"):
                first = first[3:]
            if first.strip() != b"---":
                return None
            chunks = [b"---\n"]
            consumed = len(first)
            while consumed <= MAX_FRONTMATTER_BYTES:
                line = handle.readline(MAX_FRONTMATTER_BYTES - consumed + 1)
                if not line:
                    return None
                consumed += len(line)
                if consumed > MAX_FRONTMATTER_BYTES:
                    return None
                chunks.append(line)
                if line.strip() == b"---":
                    break
            else:
                return None
        text = b"".join(chunks).decode("utf-8", errors="strict")
        if not text.endswith("\n"):
            text += "\n"
        frontmatter, _ = parse_frontmatter(text)
        return frontmatter if isinstance(frontmatter, dict) else None
    except (OSError, UnicodeError):
        return None


def _safe_load_id(skill_file: Path, root: Path) -> str | None:
    try:
        rel_dir = skill_file.parent.relative_to(root)
    except ValueError:
        return None
    parts = rel_dir.parts
    if not parts or len(parts) > 12:
        return None
    if any(part in {".", ".."} or not _SAFE_SEGMENT_RE.fullmatch(part) for part in parts):
        return None
    load_id = "/".join(parts)
    return load_id if len(load_id.encode("utf-8")) <= 192 else None


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(text or ""):
        lowered = raw.lower()
        if lowered not in _STOPWORDS:
            tokens.append(lowered)
        if "-" in lowered or "_" in lowered:
            for part in re.split(r"[-_]", lowered):
                if part and part not in _STOPWORDS:
                    tokens.append(part)
    return tokens


def _skill_should_show(
    conditions: dict[str, list[str]],
    available_tools: set[str] | None,
    available_toolsets: set[str] | None,
) -> bool:
    if available_tools is None and available_toolsets is None:
        return True
    tools = available_tools or set()
    toolsets = available_toolsets or set()
    if any(item in toolsets for item in conditions.get("fallback_for_toolsets", [])):
        return False
    if any(item in tools for item in conditions.get("fallback_for_tools", [])):
        return False
    if any(item not in toolsets for item in conditions.get("requires_toolsets", [])):
        return False
    if any(item not in tools for item in conditions.get("requires_tools", [])):
        return False
    return True


def _bounded_values(value: Any, *, max_items: int) -> tuple[str, ...]:
    values: list[str] = []
    for item in _listify(value)[:max_items]:
        cleaned = " ".join(item.split())[:96]
        if cleaned:
            values.append(cleaned)
    return tuple(values)


def _prerequisites(frontmatter: dict[str, Any]) -> dict[str, tuple[str, ...]]:
    raw = frontmatter.get("prerequisites")
    prerequisites = raw if isinstance(raw, dict) else {}
    env_vars = list(_listify(prerequisites.get("env_vars")))

    modern = frontmatter.get("required_environment_variables")
    if isinstance(modern, (str, dict)):
        modern = [modern]
    if isinstance(modern, list):
        for item in modern:
            if isinstance(item, str):
                name, optional = item.strip(), False
            elif isinstance(item, dict):
                name = str(item.get("name") or item.get("env_var") or "").strip()
                optional = bool(item.get("optional"))
            else:
                continue
            if name and not optional:
                env_vars.append(name)

    setup = frontmatter.get("setup")
    collect = setup.get("collect_secrets") if isinstance(setup, dict) else None
    if isinstance(collect, dict):
        collect = [collect]
    if isinstance(collect, list):
        for item in collect:
            if isinstance(item, dict):
                name = str(item.get("env_var") or "").strip()
                if name:
                    env_vars.append(name)

    credential_files: list[str] = []
    raw_files = frontmatter.get("required_credential_files")
    if isinstance(raw_files, (str, dict)):
        raw_files = [raw_files]
    if isinstance(raw_files, list):
        for item in raw_files:
            if isinstance(item, str):
                path = item.strip()
            elif isinstance(item, dict):
                path = str(item.get("path") or item.get("name") or "").strip()
            else:
                continue
            if path:
                credential_files.append(path)

    normalized_env = tuple(
        name
        for name in dict.fromkeys(env_vars)
        if _ENV_NAME_RE.fullmatch(name)
    )[:32]
    normalized_files = tuple(
        path[:256]
        for path in dict.fromkeys(credential_files)
        if path and len(path) <= 256
    )[:16]
    return {
        "env_vars": normalized_env,
        "commands": _bounded_values(prerequisites.get("commands"), max_items=32),
        "credential_files": normalized_files,
    }


def _credential_file_ready(relative_path: str) -> bool:
    if not relative_path or os.path.isabs(relative_path):
        return False
    try:
        home = get_hermes_home().resolve()
        candidate = (home / relative_path).resolve()
        candidate.relative_to(home)
        if not candidate.is_file():
            return False
        from agent.file_safety import get_read_block_error

        return get_read_block_error(str(candidate)) is None
    except Exception:
        return False


def _environment_value_present(name: str, snapshot: dict[str, str]) -> bool:
    return bool(snapshot.get(name) or os.environ.get(name))


def _is_ready(record: dict[str, Any]) -> bool:
    prereq = record.get("prerequisites") or {}
    try:
        from hermes_cli.config import load_env

        env_snapshot = load_env()
        if not isinstance(env_snapshot, dict):
            env_snapshot = {}
    except Exception:
        env_snapshot = {}
    if any(
        not _environment_value_present(name, env_snapshot)
        for name in prereq.get("env_vars", ())
    ):
        return False
    if any(shutil.which(name) is None for name in prereq.get("commands", ())):
        return False
    if any(
        not _credential_file_ready(path)
        for path in prereq.get("credential_files", ())
    ):
        return False
    return True


def _relevant_config_fingerprint(platform: str | None) -> str:
    raw = _load_raw_config()
    skills = raw.get("skills") if isinstance(raw, dict) else {}
    if not isinstance(skills, dict):
        skills = {}
    payload = {
        "external_dirs": skills.get("external_dirs") or [],
        "disabled": skills.get("disabled") or [],
        "platform_disabled": skills.get("platform_disabled") or {},
        "platform": platform or "",
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _catalog_revision(
    roots: list[Path],
    *,
    available_tools: set[str] | None,
    available_toolsets: set[str] | None,
    platform: str | None,
) -> tuple[str, list[tuple[Path, Path]]]:
    rows: list[tuple[str, str, int, int, int, int]] = []
    files: list[tuple[Path, Path]] = []
    for root_index, root in enumerate(roots):
        if not root.is_dir():
            continue
        for skill_file in iter_skill_index_files(root, "SKILL.md"):
            try:
                stat = skill_file.stat()
                rel = skill_file.relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            rows.append(
                (
                    str(root_index),
                    rel,
                    stat.st_mtime_ns,
                    stat.st_ctime_ns,
                    stat.st_size,
                    stat.st_ino,
                )
            )
            files.append((root, skill_file))
    payload = {
        "files": rows,
        "roots": [str(root.resolve()) for root in roots],
        "home": str(get_hermes_home().resolve()),
        "tools": sorted(available_tools) if available_tools is not None else None,
        "toolsets": sorted(available_toolsets) if available_toolsets is not None else None,
        "config": _relevant_config_fingerprint(platform),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest(), files


def _build_record(skill_file: Path, root: Path) -> dict[str, Any] | None:
    frontmatter = _read_frontmatter(skill_file)
    if not frontmatter:
        return None
    if not skill_matches_platform(frontmatter) or not skill_matches_environment(frontmatter):
        return None
    load_id = _safe_load_id(skill_file, root)
    if not load_id:
        return None
    fallback_name = skill_file.parent.name
    name = " ".join(str(frontmatter.get("name") or fallback_name).split())[:96]
    if not name:
        return None
    hermes = _metadata_hermes(frontmatter)
    category = " ".join(
        str(hermes.get("category") or load_id.rpartition("/")[0] or "general").split()
    )[:192]
    raw_conditions = extract_skill_conditions(frontmatter)
    conditions = {
        key: list(_bounded_values(value, max_items=32))
        for key, value in raw_conditions.items()
    }
    return {
        "load_id": load_id,
        "name": name,
        "fallback_name": fallback_name,
        "category": category,
        "description": " ".join(str(frontmatter.get("description") or "").split())[:1024],
        "tags": _bounded_values(
            hermes.get("tags") or frontmatter.get("tags"), max_items=32
        ),
        "aliases": _bounded_values(
            hermes.get("aliases") or frontmatter.get("aliases"), max_items=16
        ),
        "related": _bounded_values(
            hermes.get("related_skills") or frontmatter.get("related_skills"),
            max_items=16,
        ),
        "conditions": conditions,
        "prerequisites": _prerequisites(frontmatter),
    }


def _catalog(
    *,
    available_tools: set[str] | None,
    available_toolsets: set[str] | None,
    platform: str | None,
) -> tuple[str, tuple[dict[str, Any], ...]]:
    roots = get_all_skills_dirs()
    revision, files = _catalog_revision(
        roots,
        available_tools=available_tools,
        available_toolsets=available_toolsets,
        platform=platform,
    )
    with _CATALOG_CACHE_LOCK:
        cached = _CATALOG_CACHE.get(revision)
        if cached is not None:
            _CATALOG_CACHE.move_to_end(revision)
            return revision, cached

    disabled = get_disabled_skill_names(platform)
    records: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_load_ids: set[str] = set()
    for root, skill_file in files:
        record = _build_record(skill_file, root)
        if not record:
            continue
        if record["name"] in disabled or record["fallback_name"] in disabled:
            continue
        if record["name"] in seen_names or record["load_id"] in seen_load_ids:
            continue
        if not _skill_should_show(
            record["conditions"], available_tools, available_toolsets
        ):
            continue
        seen_names.add(record["name"])
        seen_load_ids.add(record["load_id"])
        records.append(record)
    frozen = tuple(records)
    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE[revision] = frozen
        _CATALOG_CACHE.move_to_end(revision)
        while len(_CATALOG_CACHE) > _CACHE_MAX:
            _CATALOG_CACHE.popitem(last=False)
    return revision, frozen


def _score_record(
    query_tokens: Counter[str], query_text: str, record: dict[str, Any]
) -> tuple[int, str]:
    name = str(record["name"]).lower()
    load_id = str(record["load_id"]).lower()
    exact = bool(
        name and re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", query_text)
    ) or bool(
        load_id
        and re.search(rf"(?<![a-z0-9]){re.escape(load_id)}(?![a-z0-9])", query_text)
    )

    weights: dict[str, int] = {}

    def add(values: Iterable[str], weight: int) -> None:
        for value in values:
            for token in _tokenize(str(value)):
                weights[token] = max(weights.get(token, 0), weight)

    add((name, load_id), 20)
    add(record.get("aliases") or (), 16)
    add(record.get("tags") or (), 10)
    add((record.get("category") or "",), 6)
    add(record.get("related") or (), 5)
    add((record.get("description") or "",), 3)

    score = sum(min(count, 3) * weights.get(token, 0) for token, count in query_tokens.items())
    if exact:
        score += 100
    return score, "exact_name" if exact else "metadata"


def _provider_item(record: dict[str, Any], score: int, match: str) -> dict[str, Any]:
    return {
        "load_id": record["load_id"],
        "score": int(score),
        "ready": bool(_is_ready(record)),
        "match": match,
    }


def _render_context(
    revision: str,
    selected: list[dict[str, Any]],
    skipped: list[dict[str, Any]],
) -> str:
    def render(include_skipped: bool = True) -> str:
        lines = [
            f'<skill-router-advisory revision="{revision[:16]}">',
            "Candidates are advisory. Load a chosen skill with skill_view before use.",
            "selected:",
        ]
        for item in selected:
            ready = "yes" if item["ready"] else "no"
            lines.append(
                f'- {item["load_id"]} | score={item["score"]} | ready={ready} | match={item["match"]}'
            )
        if include_skipped and skipped:
            lines.append("skipped:")
            for item in skipped:
                ready = "yes" if item["ready"] else "no"
                lines.append(
                    f'- {item["load_id"]} | score={item["score"]} | ready={ready} | match={item["match"]}'
                )
        lines.append("If none fits, use skills_list. Do not infer skill content from this shortlist.")
        lines.append("</skill-router-advisory>")
        return "\n".join(lines)

    context = render(include_skipped=True)
    if len(context.encode("utf-8")) > MAX_CONTEXT_BYTES:
        context = render(include_skipped=False)
    if len(context.encode("utf-8")) > MAX_CONTEXT_BYTES:
        # Load IDs are bounded, so this is defensive. Preserve a valid advisory
        # by reducing to the strongest candidate instead of byte-slicing markup.
        selected[:] = selected[:1]
        context = render(include_skipped=False)
    if len(context.encode("utf-8")) > MAX_CONTEXT_BYTES:
        return ""
    return context


def route_skills(
    task: str,
    *,
    available_tools: set[str] | None = None,
    available_toolsets: set[str] | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """Return one compact, deterministic metadata-only routing result."""
    query_text = (task or "").strip().lower()
    query_tokens = Counter(_tokenize(query_text))
    revision, records = _catalog(
        available_tools=available_tools,
        available_toolsets=available_toolsets,
        platform=platform,
    )
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    if query_tokens or query_text:
        for record in records:
            score, match = _score_record(query_tokens, query_text, record)
            if score > 0:
                ranked.append((score, match, record))
    ranked.sort(key=lambda row: (-row[0], str(row[2]["load_id"])))

    # A weak single generic overlap is not useful advice. Exact-name matches
    # bypass the threshold; metadata matches need at least one substantial field.
    if not ranked or (ranked[0][1] != "exact_name" and ranked[0][0] < 8):
        return {
            "status": "abstain",
            "revision": revision[:16],
            "selected": [],
            "skipped": [],
            "context": "",
        }

    selected = [
        _provider_item(record, score, match)
        for score, match, record in ranked[:MAX_SELECTED]
    ]
    skipped = [
        _provider_item(record, score, match)
        for score, match, record in ranked[MAX_SELECTED : MAX_SELECTED + MAX_SKIPPED]
    ]
    context = _render_context(revision, selected, skipped)
    if not context:
        return {
            "status": "abstain",
            "revision": revision[:16],
            "selected": [],
            "skipped": [],
            "context": "",
        }
    return {
        "status": "selected",
        "revision": revision[:16],
        "selected": selected,
        "skipped": skipped,
        "context": context,
    }


def get_router_mode() -> str:
    """Return ``off``, ``shadow`` or ``advisory``; invalid config fails closed."""
    if os.environ.get("HERMES_IGNORE_USER_CONFIG") == "1":
        return "off"
    raw = _load_raw_config()
    skills = raw.get("skills") if isinstance(raw, dict) else None
    router = skills.get("router") if isinstance(skills, dict) else None
    mode = str(router.get("mode") or "off").strip().lower() if isinstance(router, dict) else "off"
    return mode if mode in VALID_MODES else "off"


def _base_turn_result(mode: str, status: str) -> dict[str, Any]:
    return {
        "mode": mode,
        "status": status,
        "context": "",
        "provider_calls": 0,
        "would_inject_bytes": 0,
    }


def prepare_turn_route(
    user_message: Any,
    *,
    mode: str | None = None,
    available_tools: set[str] | None = None,
    available_toolsets: set[str] | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """Route one turn without making a provider call or loading a skill body."""
    resolved_mode = str(mode or get_router_mode()).strip().lower()
    if resolved_mode not in VALID_MODES:
        resolved_mode = "off"
    if resolved_mode == "off":
        return _base_turn_result("off", "off")
    if not isinstance(user_message, str):
        return _base_turn_result(resolved_mode, "non_text_bypass")

    if user_message.startswith(_EXPLICIT_SKILL_PREFIX):
        return _base_turn_result(resolved_mode, "explicit_skill_bypass")

    routed = route_skills(
        user_message,
        available_tools=available_tools,
        available_toolsets=available_toolsets,
        platform=platform,
    )
    context = str(routed.get("context") or "")
    result = {
        "mode": resolved_mode,
        "status": routed["status"],
        "revision": routed["revision"],
        "selected": routed["selected"],
        "skipped": routed["skipped"],
        "context": context if resolved_mode == "advisory" else "",
        "provider_calls": 0,
        "would_inject_bytes": len(context.encode("utf-8")),
    }
    return result


def prepare_turn_route_for_agent(
    agent: Any,
    user_message: Any,
    *,
    mode: str | None = None,
) -> dict[str, Any]:
    """Resolve the active agent's filters and prepare its per-turn route."""
    mode = str(mode or get_router_mode()).strip().lower()
    if mode not in VALID_MODES:
        mode = "off"
    if mode == "off":
        return _base_turn_result("off", "off")
    if getattr(agent, "api_mode", None) == "codex_app_server":
        return _base_turn_result(mode, "transport_bypass")
    raw_tools = getattr(agent, "valid_tool_names", None)
    tools = set(raw_tools) if raw_tools is not None else None
    if tools is not None and not {"skills_list", "skill_view"}.issubset(tools):
        return _base_turn_result(mode, "skill_tools_bypass")

    # Match the official skill-prompt authority: effective toolsets are derived
    # from the actual resolved tool names, not from the user's raw composite
    # toolset request (for example ``safe`` or ``all``). An empty effective set
    # stays empty; falling back to a raw request would re-enable unavailable tools.
    if tools is not None:
        toolsets: set[str] | None = set()
        try:
            from tools.registry import registry

            toolsets = {
                resolved
                for name in tools
                if (resolved := registry.get_toolset_for_tool(name))
            }
        except Exception:
            toolsets = set()
    else:
        raw_toolsets = getattr(agent, "enabled_toolsets", None)
        toolsets = set(raw_toolsets) if raw_toolsets is not None else None
    return prepare_turn_route(
        user_message,
        mode=mode,
        available_tools=tools,
        available_toolsets=toolsets,
        platform=getattr(agent, "platform", None) or None,
    )
