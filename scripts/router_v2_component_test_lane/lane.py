#!/usr/bin/env python3
"""Portable, isolated Router v2 component-test lane.

The lane runs the provider-free Router component in a separate process. It does
not install Hermes configuration, control services, or join the gateway loop.
"""
from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

SCHEMA = "router-v2-component-test-lane-v1"
LANE_CLASS = "ISOLATED_COMPONENT_TEST_ONLY"
INTEGRATION_LEVEL = "standalone_provider_free_component"
SIGNATURE_NAMESPACE = "router-v2-component-test-launch-v1"
TEST_PRINCIPAL = "router-v2-component-test-launcher"
MAX_REQUEST_BYTES = 32 * 1024
MAX_UNIX_SOCKET_PATH_BYTES = 107
CONNECTION_TIMEOUT_SECONDS = 1.0
ALLOWED_SOURCE_DIRTY_PREFIX = "scripts/router_v2_component_test_lane/"
_ORIGINAL_SOCKET = socket.socket
_ORIGINAL_POPEN = subprocess.Popen
REQUIRED_SOURCE_FILES = (
    "agent/skill_router.py",
    "agent/skill_utils.py",
    "agent/file_safety.py",
    "hermes_cli/config.py",
    "hermes_constants.py",
)
CONSTRAINTS = {
    "config_install": False,
    "gateway_integration": False,
    "provider_calls": False,
    "service_control": False,
    "tcp_listener": False,
}
SAFE_ENV_NAMES = frozenset(
    {
        "HOME",
        "HERMES_HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONHASHSEED",
        "PYTHONNOUSERSITE",
    }
)
MANIFEST_KEYS = frozenset(
    {
        "allowed_signers_sha256",
        "config_sha256",
        "constraints",
        "created_at_utc",
        "disposable_key_deleted_before_start",
        "disposable_private_key_path",
        "expires_at_utc",
        "git_executable",
        "git_executable_sha256",
        "hermes_home",
        "integration_level",
        "lane_class",
        "lane_root",
        "lane_script_sha256",
        "mode",
        "python_executable",
        "python_executable_sha256",
        "schema_version",
        "signature_namespace",
        "skills_catalog_sha256",
        "skills_root",
        "socket_path",
        "source_files",
        "source_head",
        "source_repo",
        "source_tree",
        "ssh_keygen_executable",
        "ssh_keygen_executable_sha256",
        "test_principal",
        "test_public_fingerprint",
        "verification_interval_seconds",
    }
)


class LaneError(RuntimeError):
    """Fail-closed component-lane error."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_regular_file(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise LaneError(f"unable to open regular file safely: {path}") from exc
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise LaneError(f"path is not a regular file: {path}")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(descriptor)


def atomic_json(path: Path, value: Mapping[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(dict(value), sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def parse_utc(value: Any, label: str) -> datetime:
    text = str(value or "")
    if not text.endswith("Z"):
        raise LaneError(f"{label} must use UTC Z notation")
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as exc:
        raise LaneError(f"{label} is invalid") from exc
    return parsed


def validate_socket_path(path: Path) -> None:
    encoded_length = len(os.fsencode(path))
    if encoded_length > MAX_UNIX_SOCKET_PATH_BYTES:
        raise LaneError(
            f"Unix socket path is {encoded_length} bytes; maximum is {MAX_UNIX_SOCKET_PATH_BYTES}"
        )


def sanitized_env(home: Path) -> dict[str, str]:
    return {
        "HOME": str(home),
        "HERMES_HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }


def require_sanitized_environment(home: Path) -> None:
    expected = sanitized_env(home)
    if set(os.environ) != SAFE_ENV_NAMES:
        raise LaneError("serve requires the exact sanitized environment")
    for name, value in expected.items():
        if os.environ.get(name) != value:
            raise LaneError(f"serve environment mismatch: {name}")


def run_git(repo: Path, executable: Path, *arguments: str) -> str:
    result = subprocess.run(
        [str(executable), "-C", str(repo), *arguments],
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()[-500:]
        raise LaneError(f"git {' '.join(arguments)} failed: {detail}")
    return result.stdout.strip()


def source_workspace_changes(repo: Path, executable: Path) -> list[str]:
    tracked = run_git(repo, executable, "diff", "--name-only", "HEAD", "--").splitlines()
    untracked = run_git(
        repo,
        executable,
        "ls-files",
        "--others",
        "--exclude-standard",
    ).splitlines()
    return sorted({path for path in [*tracked, *untracked] if path})


def verify_source_workspace(repo: Path, executable: Path) -> None:
    unexpected = [
        path
        for path in source_workspace_changes(repo, executable)
        if not path.startswith(ALLOWED_SOURCE_DIRTY_PREFIX)
    ]
    if unexpected:
        preview = ", ".join(unexpected[:5])
        raise LaneError(f"source checkout has changes outside the component-lane directory: {preview}")


def catalog_sha256(root: Path) -> str:
    if root.is_symlink():
        raise LaneError("skills root must not be a symlink")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise LaneError("skills root must be a real directory")
    records: list[tuple[str, str]] = []
    for current, directories, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directories:
            candidate = current_path / name
            if candidate.is_symlink():
                raise LaneError(f"skills catalog contains a directory symlink: {candidate}")
        for name in files:
            candidate = current_path / name
            details = candidate.lstat()
            if stat.S_ISLNK(details.st_mode):
                raise LaneError(f"skills catalog contains a file symlink: {candidate}")
            if not stat.S_ISREG(details.st_mode):
                raise LaneError(f"skills catalog contains a special file: {candidate}")
            if name == "SKILL.md":
                relative = candidate.relative_to(root).as_posix()
                records += [(relative, sha256_regular_file(candidate))]
    if not records:
        raise LaneError("skills catalog contains no SKILL.md files")
    digest = hashlib.sha256()
    for relative, file_hash in sorted(records):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(file_hash.encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def verified_executable(data: Mapping[str, Any], path_field: str, hash_field: str) -> Path:
    executable = Path(str(data.get(path_field) or ""))
    if not executable.is_absolute() or not executable.exists() or not executable.is_file():
        raise LaneError(f"bound executable is unavailable: {path_field}")
    if not os.access(executable, os.X_OK):
        raise LaneError(f"bound executable is not executable: {path_field}")
    if sha256_file(executable) != data.get(hash_field):
        raise LaneError(f"bound executable hash drift: {path_field}")
    return executable


def allowed_signer_fingerprint(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise LaneError("test signer registry must be a regular file")
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(lines) != 1:
        raise LaneError("test signer registry must contain exactly one signer")
    fields = lines[0].split()
    if len(fields) < 3 or fields[0] != TEST_PRINCIPAL or fields[1] != "ssh-ed25519":
        raise LaneError("test signer registry identity mismatch")
    try:
        blob = base64.b64decode(fields[2].encode("ascii"), validate=True)
    except Exception as exc:
        raise LaneError("test signer public key is not valid base64") from exc
    if len(blob) < 4:
        raise LaneError("test signer public key blob is truncated")
    name_size = int.from_bytes(blob[:4], "big")
    name_end = 4 + name_size
    if blob[4:name_end] != b"ssh-ed25519" or len(blob) < name_end + 4:
        raise LaneError("test signer public key type mismatch")
    key_size = int.from_bytes(blob[name_end : name_end + 4], "big")
    key_start = name_end + 4
    if key_size != 32 or len(blob) != key_start + key_size:
        raise LaneError("test signer Ed25519 key length mismatch")
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return "SHA256:" + digest


def verify_signature(root: Path, manifest_path: Path, data: Mapping[str, Any]) -> None:
    allowed = root / "allowed_signers.test"
    signature = root / "LAUNCH_MANIFEST.json.sig"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise LaneError("launch manifest must be a regular file")
    if signature.is_symlink() or not signature.is_file():
        raise LaneError("manifest signature must be a regular file")
    if data.get("test_principal") != TEST_PRINCIPAL:
        raise LaneError("test principal mismatch")
    if allowed_signer_fingerprint(allowed) != data.get("test_public_fingerprint"):
        raise LaneError("test signer fingerprint mismatch")
    if sha256_file(allowed) != data.get("allowed_signers_sha256"):
        raise LaneError("test signer registry hash mismatch")
    ssh_keygen = verified_executable(
        data,
        "ssh_keygen_executable",
        "ssh_keygen_executable_sha256",
    )
    result = subprocess.run(
        [
            str(ssh_keygen),
            "-Y",
            "verify",
            "-f",
            str(allowed),
            "-I",
            str(data.get("test_principal") or ""),
            "-n",
            SIGNATURE_NAMESPACE,
            "-s",
            str(signature),
        ],
        input=manifest_path.read_bytes(),
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise LaneError("test manifest signature verification failed")


def verify_lane(root: Path, *, allow_expired: bool = False) -> dict[str, Any]:
    if root.is_symlink():
        raise LaneError("lane root must not be a symlink")
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise LaneError("lane root must be a real directory")
    if root.stat().st_mode & 0o077:
        raise LaneError("lane root must not be group/world accessible")
    manifest_path = root / "LAUNCH_MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise LaneError("launch manifest must be a regular file")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != MANIFEST_KEYS:
        raise LaneError("launch manifest key denominator mismatch")
    if data.get("schema_version") != SCHEMA:
        raise LaneError("launch manifest schema mismatch")
    if data.get("lane_class") != LANE_CLASS:
        raise LaneError("lane class mismatch")
    if data.get("integration_level") != INTEGRATION_LEVEL:
        raise LaneError("integration level must remain standalone")
    if data.get("signature_namespace") != SIGNATURE_NAMESPACE:
        raise LaneError("test signature namespace mismatch")
    if data.get("mode") not in {"shadow", "advisory"}:
        raise LaneError("component mode must be shadow or advisory")
    if data.get("constraints") != CONSTRAINTS:
        raise LaneError("component-lane constraints changed")
    interval = data.get("verification_interval_seconds")
    if isinstance(interval, bool) or not isinstance(interval, int) or not 1 <= interval <= 60:
        raise LaneError("verification interval must be an integer from 1 to 60")
    created = parse_utc(data.get("created_at_utc"), "created_at_utc")
    expires = parse_utc(data.get("expires_at_utc"), "expires_at_utc")
    now = datetime.now(timezone.utc)
    if expires <= created:
        raise LaneError("expiry must follow creation")
    if not allow_expired and not created <= now < expires:
        raise LaneError("component lane is outside its validity window")
    if Path(str(data.get("lane_root") or "")).resolve() != root:
        raise LaneError("lane root binding mismatch")
    home_path = Path(str(data.get("hermes_home") or ""))
    if home_path.is_symlink():
        raise LaneError("HERMES_HOME must not be a symlink")
    home = home_path.resolve(strict=True)
    if home.parent != root or home.name != "home":
        raise LaneError("HERMES_HOME must be the lane-local home directory")
    config_path = home / "config.yaml"
    if config_path.is_symlink() or not config_path.is_file():
        raise LaneError("lane-local config must be a regular file")
    if sha256_file(config_path) != data.get("config_sha256"):
        raise LaneError("lane-local config drift")
    script_path = root / "lane.py"
    if script_path.is_symlink() or not script_path.is_file():
        raise LaneError("lane runtime script must be a regular file")
    if sha256_file(script_path) != data.get("lane_script_sha256"):
        raise LaneError("lane runtime script drift")
    private_key = Path(str(data.get("disposable_private_key_path") or ""))
    if private_key.parent != root or private_key.name != "disposable-test-signing-key":
        raise LaneError("disposable signing-key path must be lane-local")
    if data.get("disposable_key_deleted_before_start") is not True:
        raise LaneError("disposable-key deletion contract is missing")
    if private_key.exists() or Path(str(private_key) + ".pub").exists():
        raise LaneError("disposable signing key files still exist")
    source = Path(str(data.get("source_repo") or "")).resolve(strict=True)
    git_executable = verified_executable(data, "git_executable", "git_executable_sha256")
    verified_executable(data, "python_executable", "python_executable_sha256")
    if run_git(source, git_executable, "rev-parse", "HEAD") != data.get("source_head"):
        raise LaneError("source HEAD drift")
    if run_git(source, git_executable, "rev-parse", "HEAD^{tree}") != data.get("source_tree"):
        raise LaneError("source tree drift")
    verify_source_workspace(source, git_executable)
    source_files = data.get("source_files")
    if not isinstance(source_files, dict) or set(source_files) != set(REQUIRED_SOURCE_FILES):
        raise LaneError("source-file denominator mismatch")
    for relative in REQUIRED_SOURCE_FILES:
        candidate = (source / relative).resolve(strict=True)
        try:
            candidate.relative_to(source)
        except ValueError as exc:
            raise LaneError("source file escaped the checkout") from exc
        if sha256_file(candidate) != source_files[relative]:
            raise LaneError(f"source file drift: {relative}")
    skills_root = Path(str(data.get("skills_root") or ""))
    if catalog_sha256(skills_root) != data.get("skills_catalog_sha256"):
        raise LaneError("skills catalog drift")
    socket_path = Path(str(data.get("socket_path") or ""))
    if socket_path.parent != root or socket_path.name != "router-v2-test.sock":
        raise LaneError("socket path must be lane-local")
    validate_socket_path(socket_path)
    verify_signature(root, manifest_path, data)
    return data


def proc_start_ticks(pid: int) -> str:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    return raw[raw.rfind(")") + 2 :].split()[19]


def install_network_guard() -> None:
    class UnixOnlySocket(_ORIGINAL_SOCKET):
        def __init__(
            self,
            family: int = socket.AF_INET,
            type: int = socket.SOCK_STREAM,
            proto: int = 0,
            fileno: int | None = None,
        ) -> None:
            if fileno is None and family != socket.AF_UNIX:
                raise LaneError("network guard permits AF_UNIX sockets only")
            super().__init__(family, type, proto, fileno)
            if self.family != socket.AF_UNIX:
                self.close()
                raise LaneError("network guard rejected a non-AF_UNIX socket")

    def deny_connection(*_args, **_kwargs):
        raise LaneError("network guard rejected an outbound connection helper")

    socket.socket = UnixOnlySocket  # type: ignore[assignment]
    socket.create_connection = deny_connection  # type: ignore[assignment]


def install_process_guard(data: Mapping[str, Any]) -> None:
    git_executable = verified_executable(data, "git_executable", "git_executable_sha256")
    ssh_keygen_executable = verified_executable(
        data,
        "ssh_keygen_executable",
        "ssh_keygen_executable_sha256",
    )

    def allowed_command(arguments: Any) -> bool:
        if not isinstance(arguments, (list, tuple)) or not arguments:
            return False
        command = [str(item) for item in arguments]
        try:
            executable = Path(command[0]).absolute()
            if os.path.samefile(executable, git_executable):
                return len(command) >= 4 and command[1] == "-C" and command[3] in {
                    "diff",
                    "hash-object",
                    "ls-files",
                    "rev-parse",
                }
            if os.path.samefile(executable, ssh_keygen_executable):
                return len(command) >= 4 and command[1:3] == ["-Y", "verify"]
        except (FileNotFoundError, OSError):
            return False
        return False

    def guarded_popen(arguments, *args, **kwargs):
        if kwargs.get("shell") or not allowed_command(arguments):
            raise LaneError("process guard rejected a child-process command")
        return _ORIGINAL_POPEN(arguments, *args, **kwargs)

    def deny_process_launch(*_args, **_kwargs):
        raise LaneError("process guard rejected an OS process-launch helper")

    subprocess.Popen = guarded_popen  # type: ignore[assignment]
    for name in (
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "popen",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "system",
    ):
        if hasattr(os, name):
            setattr(os, name, deny_process_launch)


def verify_loaded_source_modules(source: Path, git_executable: Path) -> None:
    tracked = set(run_git(source, git_executable, "ls-files").splitlines())
    for module in list(sys.modules.values()):
        raw_origin = getattr(module, "__file__", None)
        if not raw_origin:
            continue
        origin = Path(str(raw_origin)).resolve()
        try:
            relative = origin.relative_to(source).as_posix()
        except ValueError:
            continue
        relative_parts = Path(relative).parts
        if relative.endswith(".pyc") and "__pycache__" in relative_parts:
            cache_index = relative_parts.index("__pycache__")
            filename = relative_parts[cache_index + 1]
            source_name = filename.split(".", 1)[0] + ".py"
            relative = Path(*relative_parts[:cache_index], source_name).as_posix()
        if relative not in tracked:
            raise LaneError(f"loaded first-party module is not Git-tracked: {relative}")
        expected_blob = run_git(source, git_executable, "rev-parse", f"HEAD:{relative}")
        current_blob = run_git(source, git_executable, "hash-object", "--", relative)
        if current_blob != expected_blob:
            raise LaneError(f"loaded first-party module drift: {relative}")


def load_router(data: Mapping[str, Any]):
    source = Path(str(data["source_repo"]))
    script_dir = Path(__file__).resolve().parent
    original_paths = list(sys.path)
    sys.path[:] = [str(source)] + [
        item
        for item in original_paths
        if item
        and Path(item).resolve() != script_dir
        and Path(item).resolve() != source
    ]
    from agent import skill_router

    git_executable = verified_executable(data, "git_executable", "git_executable_sha256")
    verify_loaded_source_modules(source, git_executable)
    return skill_router


def route_request(module: Any, data: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
    task = request.get("task")
    if not isinstance(task, str) or not task.strip() or len(task.encode("utf-8")) > 8192:
        raise LaneError("task must be non-empty UTF-8 text no larger than 8192 bytes")
    tools = request.get("available_tools")
    toolsets = request.get("available_toolsets")
    if tools is not None and (not isinstance(tools, list) or not all(isinstance(item, str) for item in tools)):
        raise LaneError("available_tools must be a string list or null")
    if toolsets is not None and (not isinstance(toolsets, list) or not all(isinstance(item, str) for item in toolsets)):
        raise LaneError("available_toolsets must be a string list or null")
    result = module.prepare_turn_route(
        task,
        mode=str(data["mode"]),
        available_tools=set(tools) if tools is not None else None,
        available_toolsets=set(toolsets) if toolsets is not None else None,
        platform=str(request.get("platform") or "cli"),
    )
    if not isinstance(result, dict) or result.get("provider_calls") != 0:
        raise LaneError("Router component violated the provider-free contract")
    return {
        "status": "PASS_ROUTER_V2_COMPONENT_TEST_QUERY",
        "lane_class": LANE_CLASS,
        "integration_level": INTEGRATION_LEVEL,
        "constraints": dict(CONSTRAINTS),
        "router_result": result,
    }


def serve(root: Path) -> None:
    os.umask(0o077)
    data = verify_lane(root)
    home = Path(str(data["hermes_home"]))
    require_sanitized_environment(home)
    lock_path = root / "RUN.lock"
    with lock_path.open("a+b") as lock_handle:
        os.chmod(lock_path, 0o600)
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LaneError("another component process holds the runtime lock") from exc
        install_network_guard()
        install_process_guard(data)
        module = load_router(data)
        _serve_locked(root, data, module)


def _serve_locked(root: Path, data: Mapping[str, Any], module: Any) -> None:
    socket_path = Path(str(data["socket_path"]))
    if os.path.lexists(socket_path):
        if socket_path.is_symlink() or not stat.S_ISSOCK(socket_path.lstat().st_mode):
            raise LaneError("existing socket path is not a stale Unix socket")
        socket_path.unlink()
    state_path = root / "LIVE_STATE.json"
    source = Path(str(data["source_repo"]))
    git_executable = verified_executable(data, "git_executable", "git_executable_sha256")
    state: dict[str, Any] = {
        "status": "RUNNING_ROUTER_V2_COMPONENT_TEST",
        "pid": os.getpid(),
        "pid_start_ticks": proc_start_ticks(os.getpid()),
        "socket_path": str(socket_path),
        "lane_class": LANE_CLASS,
        "integration_level": INTEGRATION_LEVEL,
        "constraints": dict(CONSTRAINTS),
        "network_guard": "python_socket_af_unix_only",
        "process_guard": "local_verification_commands_only",
        "started_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    stopping = False
    stop_reason = "signal"

    def stop_handler(_signum, _frame):
        nonlocal stopping, stop_reason
        stopping = True
        stop_reason = "signal"

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    verification_interval = int(data["verification_interval_seconds"])
    next_verification = time.monotonic() + verification_interval
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(socket_path))
        os.chmod(socket_path, 0o600)
        server.listen(8)
        server.settimeout(0.5)
        atomic_json(state_path, state)
        while not stopping:
            if time.monotonic() >= next_verification:
                try:
                    verify_lane(root)
                except Exception as exc:
                    stopping = True
                    stop_reason = f"automatic_verification_failed:{type(exc).__name__}:{str(exc)[:200]}"
                    continue
                next_verification = time.monotonic() + verification_interval
            try:
                connection, _ = server.accept()
            except socket.timeout:
                continue
            with connection:
                try:
                    connection.settimeout(CONNECTION_TIMEOUT_SECONDS)
                    raw = b""
                    while b"\n" not in raw and len(raw) <= MAX_REQUEST_BYTES:
                        try:
                            chunk = connection.recv(4096)
                        except socket.timeout as exc:
                            raise LaneError("request deadline exceeded before newline") from exc
                        if not chunk:
                            break
                        raw += chunk
                    if len(raw) > MAX_REQUEST_BYTES:
                        raise LaneError("request too large")
                    if b"\n" not in raw:
                        raise LaneError("request ended before newline")
                    request = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
                    if not isinstance(request, dict):
                        raise LaneError("request must be an object")
                    current = verify_lane(root)
                    if request.get("health") is True:
                        response = {
                            "status": state["status"],
                            "pid": state["pid"],
                            "pid_start_ticks": state["pid_start_ticks"],
                            "lane_class": LANE_CLASS,
                            "integration_level": INTEGRATION_LEVEL,
                            "constraints": dict(CONSTRAINTS),
                            "environment_names": sorted(os.environ),
                            "network_guard": state["network_guard"],
                            "process_guard": state["process_guard"],
                            "expires_at_utc": current["expires_at_utc"],
                        }
                    else:
                        response = route_request(module, current, request)
                        verify_loaded_source_modules(source, git_executable)
                except Exception as exc:
                    response = {
                        "status": "BLOCK_ROUTER_V2_COMPONENT_TEST_REQUEST",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                    }
                try:
                    connection.sendall(
                        json.dumps(response, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
                    )
                except (BrokenPipeError, ConnectionResetError, socket.timeout):
                    pass
    try:
        socket_path.unlink()
    except FileNotFoundError:
        pass
    state["status"] = "STOPPED_ROUTER_V2_COMPONENT_TEST"
    state["stop_reason"] = stop_reason
    state["stopped_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    atomic_json(state_path, state)


def call_socket(root: Path, request: Mapping[str, Any]) -> dict[str, Any]:
    data = verify_lane(root)
    socket_path = Path(str(data["socket_path"]))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(socket_path))
        client.sendall(json.dumps(dict(request), sort_keys=True).encode("utf-8") + b"\n")
        raw = b""
        while b"\n" not in raw:
            chunk = client.recv(4096)
            if not chunk:
                break
            raw += chunk
    if not raw:
        raise LaneError("component process returned no response")
    return json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))


def start(root: Path) -> dict[str, Any]:
    data = verify_lane(root)
    state_path = root / "LIVE_STATE.json"
    if state_path.exists():
        try:
            prior = json.loads(state_path.read_text(encoding="utf-8"))
            prior_pid = int(prior.get("pid") or 0)
            if prior_pid > 1 and Path(f"/proc/{prior_pid}").exists():
                if proc_start_ticks(prior_pid) == str(prior.get("pid_start_ticks")):
                    raise LaneError("component process is already running")
        except (ValueError, FileNotFoundError, json.JSONDecodeError):
            pass
    script = root / "lane.py"
    python_executable = verified_executable(data, "python_executable", "python_executable_sha256")
    log_path = root / "lane.log"
    log_handle = log_path.open("ab", buffering=0)
    os.chmod(log_path, 0o600)
    process = subprocess.Popen(
        [str(python_executable), str(script), "serve", "--root", str(root)],
        cwd=str(root),
        env=sanitized_env(Path(str(data["hermes_home"]))),
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        close_fds=True,
    )
    log_handle.close()
    deadline = time.monotonic() + 15
    last_error = "socket not ready"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            raise LaneError(f"component process exited during start: {detail}")
        if Path(str(data["socket_path"])).is_socket():
            try:
                health = call_socket(root, {"health": True})
                if health.get("status") == "RUNNING_ROUTER_V2_COMPONENT_TEST":
                    return health
                last_error = str(health)
            except Exception as exc:
                last_error = str(exc)
        time.sleep(0.1)
    try:
        os.kill(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    raise LaneError(f"component process failed readiness: {last_error}")


def stop(root: Path) -> dict[str, Any]:
    state_path = root / "LIVE_STATE.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    pid = int(state["pid"])
    if proc_start_ticks(pid) != str(state["pid_start_ticks"]):
        raise LaneError("PID start-time mismatch; refusing to signal")
    cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    expected_script = str((root / "lane.py").resolve())
    if expected_script not in cmdline or " serve " not in f" {cmdline} ":
        raise LaneError("PID command identity mismatch; refusing to signal")
    os.kill(pid, signal.SIGTERM)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and Path(f"/proc/{pid}").exists():
        time.sleep(0.1)
    if Path(f"/proc/{pid}").exists():
        raise LaneError("component process did not stop before timeout")
    final_state = json.loads(state_path.read_text(encoding="utf-8"))
    if final_state.get("status") != "STOPPED_ROUTER_V2_COMPONENT_TEST":
        raise LaneError("component process stopped without a final state receipt")
    return {
        "status": "PASS_ROUTER_V2_COMPONENT_TEST_STOPPED",
        "pid": pid,
        "stop_reason": final_state.get("stop_reason"),
        "socket_present": Path(str(state["socket_path"])).exists(),
    }


def split_csv(value: str | None) -> list[str] | None:
    if value is None:
        return None
    return [item.strip() for item in value.split(",") if item.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify", "start", "serve", "health", "query", "stop"))
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--task")
    parser.add_argument("--tools")
    parser.add_argument("--toolsets")
    parser.add_argument("--platform", default="cli")
    arguments = parser.parse_args()
    try:
        root = arguments.root.resolve(strict=True)
        if arguments.command == "verify":
            data = verify_lane(root)
            output = {
                "status": "PASS_ROUTER_V2_COMPONENT_TEST_LANE_VERIFIED",
                "lane_class": data["lane_class"],
                "integration_level": data["integration_level"],
                "constraints": data["constraints"],
            }
        elif arguments.command == "start":
            output = start(root)
        elif arguments.command == "serve":
            serve(root)
            return 0
        elif arguments.command == "health":
            output = call_socket(root, {"health": True})
        elif arguments.command == "query":
            output = call_socket(
                root,
                {
                    "task": arguments.task or "",
                    "available_tools": split_csv(arguments.tools),
                    "available_toolsets": split_csv(arguments.toolsets),
                    "platform": arguments.platform,
                },
            )
        else:
            output = stop(root)
        print(json.dumps(output, sort_keys=True, separators=(",", ":")))
        return 1 if str(output.get("status", "")).startswith("BLOCK_") else 0
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "BLOCK_ROUTER_V2_COMPONENT_TEST_LANE",
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
