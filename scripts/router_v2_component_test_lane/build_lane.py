#!/usr/bin/env python3
"""Build a signed Router v2 component-test runtime directory."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from lane import (
    CONSTRAINTS,
    INTEGRATION_LEVEL,
    LANE_CLASS,
    MANIFEST_KEYS,
    REQUIRED_SOURCE_FILES,
    SCHEMA,
    SIGNATURE_NAMESPACE,
    TEST_PRINCIPAL,
    catalog_sha256,
    sha256_file,
    validate_socket_path,
    verify_source_workspace,
)


def run(command: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        command,
        env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
        input=input_bytes,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).decode("utf-8", "replace")[-1000:]
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}: {detail}")
    return result


def resolve_executable(name: str) -> Path:
    candidate = shutil.which(name)
    if not candidate:
        raise RuntimeError(f"required executable is unavailable: {name}")
    path = Path(candidate).absolute()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise RuntimeError(f"required executable is not usable: {path}")
    return path


def git(repo: Path, executable: Path, *arguments: str) -> str:
    return run([str(executable), "-C", str(repo), *arguments]).stdout.decode("utf-8").strip()


def utc_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def populate_template(
    template: dict[str, Any],
    *,
    root: Path,
    source: Path,
    skills: Path,
    home: Path,
    config_path: Path,
    lane_script: Path,
    private_key: Path,
    allowed_signers: Path,
    fingerprint: str,
    mode: str,
    created: datetime,
    expires: datetime,
    verification_interval: int,
    git_executable: Path,
    ssh_keygen_executable: Path,
    python_executable: Path,
) -> dict[str, Any]:
    if set(template) != MANIFEST_KEYS:
        raise RuntimeError("manifest template key denominator mismatch")
    template.update(
        {
            "allowed_signers_sha256": sha256_file(allowed_signers),
            "config_sha256": sha256_file(config_path),
            "constraints": dict(CONSTRAINTS),
            "created_at_utc": utc_z(created),
            "disposable_key_deleted_before_start": True,
            "disposable_private_key_path": str(private_key),
            "expires_at_utc": utc_z(expires),
            "git_executable": str(git_executable),
            "git_executable_sha256": sha256_file(git_executable),
            "hermes_home": str(home),
            "integration_level": INTEGRATION_LEVEL,
            "lane_class": LANE_CLASS,
            "lane_root": str(root),
            "lane_script_sha256": sha256_file(lane_script),
            "mode": mode,
            "python_executable": str(python_executable),
            "python_executable_sha256": sha256_file(python_executable),
            "schema_version": SCHEMA,
            "signature_namespace": SIGNATURE_NAMESPACE,
            "skills_catalog_sha256": catalog_sha256(skills),
            "skills_root": str(skills),
            "socket_path": str(root / "router-v2-test.sock"),
            "source_files": {relative: sha256_file(source / relative) for relative in REQUIRED_SOURCE_FILES},
            "source_head": git(source, git_executable, "rev-parse", "HEAD"),
            "source_repo": str(source),
            "source_tree": git(source, git_executable, "rev-parse", "HEAD^{tree}"),
            "ssh_keygen_executable": str(ssh_keygen_executable),
            "ssh_keygen_executable_sha256": sha256_file(ssh_keygen_executable),
            "test_principal": TEST_PRINCIPAL,
            "test_public_fingerprint": fingerprint,
            "verification_interval_seconds": verification_interval,
        }
    )
    return template


def finish_signed_build(
    *,
    lane_source_dir: Path,
    root: Path,
    source: Path,
    skills: Path,
    home: Path,
    config_path: Path,
    runtime_lane_script: Path,
    mode: str,
    hours: int,
    verification_interval: int,
    git_executable: Path,
    ssh_keygen_executable: Path,
    python_executable: Path,
) -> dict[str, Any]:
    private_key = root / "disposable-test-signing-key"
    public_key = Path(str(private_key) + ".pub")
    try:
        run(
            [
                str(ssh_keygen_executable),
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "router-v2-component-test-disposable",
                "-f",
                str(private_key),
            ]
        )
        public_line = public_key.read_text(encoding="utf-8").strip()
        allowed_signers = root / "allowed_signers.test"
        allowed_signers.write_text(f"{TEST_PRINCIPAL} {public_line}\n", encoding="utf-8")
        os.chmod(allowed_signers, 0o600)
        fingerprint_output = run(
            [str(ssh_keygen_executable), "-lf", str(public_key), "-E", "sha256"]
        ).stdout.decode("utf-8")
        fingerprint = fingerprint_output.strip().split()[1]

        template_path = lane_source_dir / "launch_manifest.template.json"
        template = json.loads(template_path.read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc)
        manifest = populate_template(
            template,
            root=root,
            source=source,
            skills=skills,
            home=home,
            config_path=config_path,
            lane_script=runtime_lane_script,
            private_key=private_key,
            allowed_signers=allowed_signers,
            fingerprint=fingerprint,
            mode=mode,
            created=now,
            expires=now + timedelta(hours=hours),
            verification_interval=verification_interval,
            git_executable=git_executable,
            ssh_keygen_executable=ssh_keygen_executable,
            python_executable=python_executable,
        )
        manifest_path = root / "LAUNCH_MANIFEST.json"
        manifest_path.write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        os.chmod(manifest_path, 0o600)
        run(
            [
                str(ssh_keygen_executable),
                "-Y",
                "sign",
                "-f",
                str(private_key),
                "-n",
                SIGNATURE_NAMESPACE,
                str(manifest_path),
            ]
        )
        signature = root / "LAUNCH_MANIFEST.json.sig"
        os.chmod(signature, 0o600)
        run(
            [
                str(ssh_keygen_executable),
                "-Y",
                "verify",
                "-f",
                str(allowed_signers),
                "-I",
                TEST_PRINCIPAL,
                "-n",
                SIGNATURE_NAMESPACE,
                "-s",
                str(signature),
            ],
            input_bytes=manifest_path.read_bytes(),
        )

        private_key.unlink()
        public_key.unlink()
        if private_key.exists() or public_key.exists():
            raise RuntimeError("disposable signing-key deletion failed")
        verification = run(
            [str(python_executable), str(runtime_lane_script), "verify", "--root", str(root)]
        )
        verification_data = json.loads(verification.stdout.decode("utf-8").splitlines()[-1])
        if verification_data.get("status") != "PASS_ROUTER_V2_COMPONENT_TEST_LANE_VERIFIED":
            raise RuntimeError("runtime lane verifier did not pass")

        receipt = {
            "status": "PASS_ROUTER_V2_COMPONENT_TEST_LANE_BUILT",
            "root": str(root),
            "manifest_sha256": sha256_file(manifest_path),
            "manifest_signature_sha256": sha256_file(signature),
            "allowed_signers_sha256": sha256_file(allowed_signers),
            "lane_script_sha256": sha256_file(runtime_lane_script),
            "skills_catalog_sha256": manifest["skills_catalog_sha256"],
            "test_public_fingerprint": fingerprint,
            "disposable_signing_key_present": False,
            "expires_at_utc": manifest["expires_at_utc"],
            "constraints": dict(CONSTRAINTS),
        }
        receipt_path = root / "BUILD_RECEIPT.json"
        receipt_path.write_text(
            json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        os.chmod(receipt_path, 0o600)
        return receipt
    finally:
        for key_file in (private_key, public_key):
            try:
                key_file.unlink()
            except FileNotFoundError:
                pass


def main() -> int:
    lane_source_dir = Path(__file__).resolve().parent
    default_source = lane_source_dir.parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--source-repo", type=Path, default=default_source)
    parser.add_argument("--skills-dir", type=Path, default=lane_source_dir / "fixtures" / "skills")
    parser.add_argument("--mode", choices=("shadow", "advisory"), default="advisory")
    parser.add_argument("--hours", type=int, default=4)
    parser.add_argument("--verification-interval", type=int, default=5)
    arguments = parser.parse_args()

    os.umask(0o077)
    root = arguments.root.expanduser().resolve()
    source_input = arguments.source_repo.expanduser()
    skills_input = arguments.skills_dir.expanduser()
    if source_input.is_symlink():
        raise RuntimeError("source repository root must not be a symlink")
    if skills_input.is_symlink():
        raise RuntimeError("skills root must not be a symlink")
    source = source_input.resolve(strict=True)
    skills = skills_input.resolve(strict=True)
    if root.exists():
        raise RuntimeError(f"runtime root already exists: {root}")
    if not 1 <= arguments.hours <= 24:
        raise RuntimeError("hours must be in the range 1..24")
    if not 1 <= arguments.verification_interval <= 60:
        raise RuntimeError("verification interval must be in the range 1..60")
    validate_socket_path(root / "router-v2-test.sock")

    git_executable = resolve_executable("git")
    ssh_keygen_executable = resolve_executable("ssh-keygen")
    python_executable = Path(sys.executable).absolute()
    if not python_executable.is_file() or not os.access(python_executable, os.X_OK):
        raise RuntimeError(f"Python executable is not usable: {python_executable}")
    for relative in REQUIRED_SOURCE_FILES:
        if not (source / relative).is_file():
            raise RuntimeError(f"Router source file is missing: {relative}")
    git(source, git_executable, "rev-parse", "--is-inside-work-tree")
    verify_source_workspace(source, git_executable)
    catalog_sha256(skills)

    root.mkdir(parents=True, mode=0o700)
    home = root / "home"
    home.mkdir(mode=0o700)
    (home / "skills").mkdir(mode=0o700)
    config_path = home / "config.yaml"
    config = {
        "skills": {
            "external_dirs": [str(skills)],
            "router": {"mode": arguments.mode},
        }
    }
    config_path.write_text(json.dumps(config, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.chmod(config_path, 0o600)

    source_lane_script = lane_source_dir / "lane.py"
    runtime_lane_script = root / "lane.py"
    shutil.copy2(source_lane_script, runtime_lane_script)
    os.chmod(runtime_lane_script, 0o500)

    receipt = finish_signed_build(
        lane_source_dir=lane_source_dir,
        root=root,
        source=source,
        skills=skills,
        home=home,
        config_path=config_path,
        runtime_lane_script=runtime_lane_script,
        mode=arguments.mode,
        hours=arguments.hours,
        verification_interval=arguments.verification_interval,
        git_executable=git_executable,
        ssh_keygen_executable=ssh_keygen_executable,
        python_executable=python_executable,
    )
    print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
