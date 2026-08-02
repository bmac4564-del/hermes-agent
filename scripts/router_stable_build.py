#!/usr/bin/env python3
"""The sole Hermes entry point for Router Stable-class build launches.

This wrapper re-executes itself under isolated Python, loads the authority
module from its exact repository path, verifies the immutable control-plane
packet, then replaces itself with that packet's guarded launcher. It never
invokes a builder directly and never uses a shell.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import sys
from pathlib import Path
from typing import Any, Callable, cast


def _minimal_env() -> dict[str, str]:
    return {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }


def _ensure_isolated() -> None:
    if sys.flags.isolated:
        return
    script = str(Path(__file__).resolve(strict=True))
    os.execve(
        sys.executable,
        [sys.executable, "-I", "-B", script, *sys.argv[1:]],
        _minimal_env(),
    )
    raise RuntimeError("isolated re-exec unexpectedly returned")


def _load_authority_functions() -> tuple[Callable[[Any], Any], Callable[[], dict[str, str]]]:
    module_path = Path(__file__).resolve().parents[1] / "agent" / "router_authority.py"
    spec = importlib.util.spec_from_file_location("_hermes_router_build_authority", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot create exact authority module spec")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    verify = getattr(module, "_verify_packet", None)
    sanitized = getattr(module, "_sanitized_env", None)
    if not callable(verify) or not callable(sanitized):
        raise RuntimeError("exact authority module lacks required functions")
    return cast(Callable[[Any], Any], verify), cast(
        Callable[[], dict[str, str]], sanitized
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-plane-root", required=True)
    parser.add_argument("--control-plane-manifest-sha256", required=True)
    parser.add_argument("--control-plane-seal-sha256", required=True)
    parser.add_argument("--control-plane-verifier-sha256", required=True)
    parser.add_argument("--authority-gate-sha256", required=True)
    parser.add_argument("--guarded-launcher-sha256", required=True)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--trust-root", required=True)
    parser.add_argument("--trust-root-sha256", required=True)
    parser.add_argument("--allowed-signers", required=True)
    parser.add_argument("--allowed-signers-sha256", required=True)
    parser.add_argument("--witness-key", required=True)
    parser.add_argument("--verify-only", action="store_true")
    return parser.parse_args()


def main() -> int:
    _ensure_isolated()
    verify_packet, sanitized_env = _load_authority_functions()
    args = parse_args()
    config = {
        "control_plane_root": args.control_plane_root,
        "control_plane_manifest_sha256": args.control_plane_manifest_sha256,
        "control_plane_seal_sha256": args.control_plane_seal_sha256,
        "control_plane_verifier_sha256": args.control_plane_verifier_sha256,
        "authority_gate_sha256": args.authority_gate_sha256,
        "guarded_launcher_sha256": args.guarded_launcher_sha256,
        "policy_sha256": args.policy_sha256,
    }
    packet_root, _ = verify_packet(config)
    launcher = packet_root / "control_plane" / "guarded_launcher.py"
    command = [
        sys.executable,
        "-I",
        "-B",
        str(launcher),
        "--workspace",
        str(Path(args.workspace).resolve(strict=True)),
        "--bundle",
        str(Path(args.bundle).resolve(strict=True)),
        "--trust-root",
        str(Path(args.trust_root).resolve(strict=True)),
        "--trust-root-sha256",
        args.trust_root_sha256,
        "--allowed-signers",
        str(Path(args.allowed_signers).resolve(strict=True)),
        "--allowed-signers-sha256",
        args.allowed_signers_sha256,
        "--witness-key",
        str(Path(args.witness_key).resolve(strict=True)),
    ]
    if args.verify_only:
        command.append("--verify-only")
    os.execve(sys.executable, command, sanitized_env())
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
