#!/usr/bin/env python3
"""End-to-end test runner for the Router v2 component-test lane."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

LANE_DIR = Path(__file__).resolve().parent
BUILD = LANE_DIR / "build_lane.py"
SOURCE = LANE_DIR.parents[1]
FIXTURES = LANE_DIR / "fixtures" / "skills"
NAMESPACE = "router-v2-component-test-launch-v1"
PRINCIPAL = "router-v2-component-test-launcher"
SAFE_ENV_NAMES = {
    "HOME",
    "HERMES_HOME",
    "LANG",
    "LC_ALL",
    "PATH",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONHASHSEED",
    "PYTHONNOUSERSITE",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(
    command: list[str],
    *,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        command,
        input=input_bytes,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def json_result(command: list[str], expected_returncode: int = 0) -> dict[str, Any]:
    result = execute(command)
    if result.returncode != expected_returncode:
        raise AssertionError(
            f"unexpected return code {result.returncode} for {command}: "
            f"{(result.stderr or result.stdout).decode('utf-8', 'replace')[-2000:]}"
        )
    lines = result.stdout.decode("utf-8").splitlines()
    if not lines:
        raise AssertionError(f"no JSON output from {command}")
    return json.loads(lines[-1])


def build(root: Path, skills: Path, *, interval: int = 1) -> dict[str, Any]:
    return json_result(
        [
            sys.executable,
            str(BUILD),
            "--root",
            str(root),
            "--source-repo",
            str(SOURCE),
            "--skills-dir",
            str(skills),
            "--hours",
            "1",
            "--verification-interval",
            str(interval),
        ]
    )


def runtime_env(manifest: dict[str, Any]) -> dict[str, str]:
    home = str(manifest["hermes_home"])
    return {
        "HOME": home,
        "HERMES_HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }


def resign(root: Path, mutate) -> None:
    manifest_path = root / "LAUNCH_MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mutate(manifest)
    ssh_keygen = str(manifest["ssh_keygen_executable"])
    private_key = root / "disposable-test-signing-key"
    keygen = execute(
        [
            ssh_keygen,
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "router-v2-component-negative-control",
            "-f",
            str(private_key),
        ]
    )
    if keygen.returncode != 0:
        raise AssertionError(keygen.stderr.decode("utf-8", "replace"))
    public_key = Path(str(private_key) + ".pub")
    public_line = public_key.read_text(encoding="utf-8").strip()
    allowed = root / "allowed_signers.test"
    allowed.write_text(f"{PRINCIPAL} {public_line}\n", encoding="utf-8")
    os.chmod(allowed, 0o600)
    fingerprint = execute([ssh_keygen, "-lf", str(public_key), "-E", "sha256"])
    if fingerprint.returncode != 0:
        raise AssertionError(fingerprint.stderr.decode("utf-8", "replace"))
    manifest["allowed_signers_sha256"] = sha(allowed)
    manifest["test_public_fingerprint"] = fingerprint.stdout.decode("utf-8").strip().split()[1]
    manifest["disposable_private_key_path"] = str(private_key)
    manifest_path.write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    signature = root / "LAUNCH_MANIFEST.json.sig"
    signature.unlink(missing_ok=True)
    signed = execute(
        [
            ssh_keygen,
            "-Y",
            "sign",
            "-f",
            str(private_key),
            "-n",
            NAMESPACE,
            str(manifest_path),
        ]
    )
    if signed.returncode != 0:
        raise AssertionError(signed.stderr.decode("utf-8", "replace"))
    private_key.unlink()
    public_key.unlink()


def assert_block(root: Path, expected_fragment: str) -> dict[str, Any]:
    output = json_result(
        [sys.executable, str(root / "lane.py"), "verify", "--root", str(root)],
        expected_returncode=1,
    )
    if output.get("status") != "BLOCK_ROUTER_V2_COMPONENT_TEST_LANE":
        raise AssertionError(output)
    if expected_fragment not in str(output.get("error")):
        raise AssertionError((expected_fragment, output))
    return {"status": "PASS_EXPECTED_BLOCK", "error": output["error"]}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="router-v2-component-lane-test-") as temporary:
        base = Path(temporary)
        skills = base / "skills"
        shutil.copytree(FIXTURES, skills)
        runtime = base / "runtime"
        build_receipt = build(runtime, skills)
        if build_receipt.get("status") != "PASS_ROUTER_V2_COMPONENT_TEST_LANE_BUILT":
            raise AssertionError(build_receipt)
        if (runtime / "disposable-test-signing-key").exists() or (
            runtime / "disposable-test-signing-key.pub"
        ).exists():
            raise AssertionError("disposable signing-key files remain")

        started = False
        try:
            health = json_result(
                [
                    sys.executable,
                    str(runtime / "lane.py"),
                    "start",
                    "--root",
                    str(runtime),
                ]
            )
            started = True
            if health.get("status") != "RUNNING_ROUTER_V2_COMPONENT_TEST":
                raise AssertionError(health)
            if set(health.get("environment_names", [])) != SAFE_ENV_NAMES:
                raise AssertionError(health)
            if any(health.get("constraints", {}).values()):
                raise AssertionError(health)
            if health.get("network_guard") != "python_socket_af_unix_only":
                raise AssertionError(health)
            if health.get("process_guard") != "local_verification_commands_only":
                raise AssertionError(health)
            pid = int(health["pid"])
            environment_names = sorted(
                entry.split(b"=", 1)[0].decode("utf-8")
                for entry in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                if entry
            )
            if set(environment_names) != SAFE_ENV_NAMES:
                raise AssertionError(environment_names)
            ss = shutil.which("ss")
            if ss:
                listeners = execute([ss, "-ltnp"]).stdout.decode("utf-8", "replace")
                if f"pid={pid}," in listeners:
                    raise AssertionError("component process opened a TCP listener")
            manifest = json.loads((runtime / "LAUNCH_MANIFEST.json").read_text(encoding="utf-8"))
            duplicate = execute(
                [
                    str(manifest["python_executable"]),
                    str(runtime / "lane.py"),
                    "serve",
                    "--root",
                    str(runtime),
                ],
                env=runtime_env(manifest),
                timeout=30,
            )
            duplicate_output = (duplicate.stdout or duplicate.stderr).decode("utf-8", "replace")
            if duplicate.returncode == 0 or "runtime lock" not in duplicate_output:
                raise AssertionError((duplicate.returncode, duplicate_output))
            if not Path(f"/proc/{pid}").exists():
                raise AssertionError("duplicate serve attempt disrupted the active process")
            duplicate_serve = {
                "status": "PASS_DUPLICATE_SERVE_BLOCKED",
                "active_pid": pid,
            }

            query_cases = [
                ("Create an Excel workbook with spreadsheet charts", "productivity/xlsx"),
                ("Manage Docker containers images volumes networks and Compose", "devops/docker-management"),
                ("Inspect GitHub pull requests checks reviews and CI workflows", "github/github-workflows"),
            ]
            query_receipts: list[dict[str, Any]] = []
            for task, expected in query_cases:
                response = json_result(
                    [
                        sys.executable,
                        str(runtime / "lane.py"),
                        "query",
                        "--root",
                        str(runtime),
                        "--task",
                        task,
                        "--tools",
                        "skills_list,skill_view,terminal",
                        "--toolsets",
                        "skills,terminal",
                    ]
                )
                if response.get("status") != "PASS_ROUTER_V2_COMPONENT_TEST_QUERY":
                    raise AssertionError(response)
                result = response["router_result"]
                if result.get("provider_calls") != 0 or result.get("mode") != "advisory":
                    raise AssertionError(result)
                selected = [item["load_id"] for item in result["selected"]]
                if expected not in selected:
                    raise AssertionError((expected, selected))
                query_receipts += [
                    {
                        "task": task,
                        "expected": expected,
                        "selected": selected,
                        "revision": result["revision"],
                        "provider_calls": 0,
                    }
                ]
            refused = json_result(
                [
                    sys.executable,
                    str(runtime / "lane.py"),
                    "query",
                    "--root",
                    str(runtime),
                    "--task",
                    "",
                ],
                expected_returncode=1,
            )
            if refused.get("status") != "BLOCK_ROUTER_V2_COMPONENT_TEST_REQUEST":
                raise AssertionError(refused)
            stalled_client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stalled_client.connect(str(runtime / "router-v2-test.sock"))
            stalled_client.sendall(b"{")
            stop_started = time.monotonic()
            try:
                stopped = json_result(
                    [sys.executable, str(runtime / "lane.py"), "stop", "--root", str(runtime)]
                )
            finally:
                stalled_client.close()
            stop_elapsed_seconds = time.monotonic() - stop_started
            started = False
            if stopped.get("status") != "PASS_ROUTER_V2_COMPONENT_TEST_STOPPED":
                raise AssertionError(stopped)
            if stop_elapsed_seconds >= 10:
                raise AssertionError(f"partial client delayed stop for {stop_elapsed_seconds:.3f}s")
            partial_client_stop = {
                "status": "PASS_PARTIAL_CLIENT_BOUNDED",
                "elapsed_seconds": round(stop_elapsed_seconds, 3),
            }
            if (runtime / "router-v2-test.sock").exists():
                raise AssertionError("Unix socket remains after stop")
        finally:
            if started:
                execute([sys.executable, str(runtime / "lane.py"), "stop", "--root", str(runtime)])

        fixture_to_drift = skills / "productivity" / "xlsx" / "SKILL.md"
        fixture_to_drift.write_text(
            fixture_to_drift.read_text(encoding="utf-8") + "\nDrift fixture.\n",
            encoding="utf-8",
        )
        catalog_drift = assert_block(runtime, "skills catalog drift")

        autostop_skills = base / "autostop-skills"
        shutil.copytree(FIXTURES, autostop_skills)
        autostop_runtime = base / "autostop-runtime"
        build(autostop_runtime, autostop_skills, interval=1)
        autostop_health = json_result(
            [
                sys.executable,
                str(autostop_runtime / "lane.py"),
                "start",
                "--root",
                str(autostop_runtime),
            ]
        )
        autostop_pid = int(autostop_health["pid"])
        autostop_fixture = autostop_skills / "devops" / "docker-management" / "SKILL.md"
        autostop_fixture.write_text(
            autostop_fixture.read_text(encoding="utf-8") + "\nAutomatic drift fixture.\n",
            encoding="utf-8",
        )
        autostop_deadline = time.monotonic() + 15
        while Path(f"/proc/{autostop_pid}").exists() and time.monotonic() < autostop_deadline:
            time.sleep(0.1)
        if Path(f"/proc/{autostop_pid}").exists():
            execute(
                [
                    sys.executable,
                    str(autostop_runtime / "lane.py"),
                    "stop",
                    "--root",
                    str(autostop_runtime),
                ]
            )
            raise AssertionError("component process did not automatically stop on catalog drift")
        autostop_state = json.loads(
            (autostop_runtime / "LIVE_STATE.json").read_text(encoding="utf-8")
        )
        if autostop_state.get("status") != "STOPPED_ROUTER_V2_COMPONENT_TEST":
            raise AssertionError(autostop_state)
        if "automatic_verification_failed:LaneError:skills catalog drift" not in str(
            autostop_state.get("stop_reason")
        ):
            raise AssertionError(autostop_state)
        if (autostop_runtime / "router-v2-test.sock").exists():
            raise AssertionError("automatic fail-stop left the Unix socket present")
        automatic_fail_stop = {
            "status": "PASS_AUTOMATIC_FAIL_STOP",
            "pid": autostop_pid,
            "stop_reason": autostop_state["stop_reason"],
            "socket_present": False,
        }

        signature_skills = base / "signature-skills"
        shutil.copytree(FIXTURES, signature_skills)
        signature_runtime = base / "signature-runtime"
        build(signature_runtime, signature_skills)
        signature_manifest = signature_runtime / "LAUNCH_MANIFEST.json"
        signature_data = json.loads(signature_manifest.read_text(encoding="utf-8"))
        signature_data["mode"] = "shadow"
        signature_manifest.write_text(
            json.dumps(signature_data, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="utf-8",
        )
        signature_tamper = assert_block(signature_runtime, "signature verification failed")

        constraint_skills = base / "constraint-skills"
        shutil.copytree(FIXTURES, constraint_skills)
        constraint_runtime = base / "constraint-runtime"
        build(constraint_runtime, constraint_skills)
        resign(
            constraint_runtime,
            lambda manifest: manifest["constraints"].__setitem__("gateway_integration", True),
        )
        signed_constraint = assert_block(constraint_runtime, "constraints changed")

        script_skills = base / "script-skills"
        shutil.copytree(FIXTURES, script_skills)
        script_runtime = base / "script-runtime"
        build(script_runtime, script_skills)
        runtime_script = script_runtime / "lane.py"
        os.chmod(runtime_script, 0o700)
        runtime_script.write_text(runtime_script.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        script_drift = assert_block(script_runtime, "runtime script drift")

        symlink_skills = base / "symlink-skills"
        shutil.copytree(FIXTURES, symlink_skills)
        os.symlink(
            symlink_skills / "productivity" / "xlsx" / "SKILL.md",
            symlink_skills / "linked-SKILL.md",
        )
        symlink_build = execute(
            [
                sys.executable,
                str(BUILD),
                "--root",
                str(base / "symlink-runtime"),
                "--source-repo",
                str(SOURCE),
                "--skills-dir",
                str(symlink_skills),
            ]
        )
        if symlink_build.returncode == 0 or b"file symlink" not in (symlink_build.stderr or symlink_build.stdout):
            raise AssertionError("symlink catalog build did not fail closed")

        fifo_skills = base / "fifo-skills"
        shutil.copytree(FIXTURES, fifo_skills)
        fifo_skill = fifo_skills / "productivity" / "xlsx" / "SKILL.md"
        fifo_skill.unlink()
        os.mkfifo(fifo_skill)
        fifo_build = execute(
            [
                sys.executable,
                str(BUILD),
                "--root",
                str(base / "fifo-runtime"),
                "--source-repo",
                str(SOURCE),
                "--skills-dir",
                str(fifo_skills),
            ],
            timeout=30,
        )
        if fifo_build.returncode == 0 or b"special file" not in (fifo_build.stderr or fifo_build.stdout):
            raise AssertionError("special-file catalog build did not fail closed")

        long_root = base / ("long-root-" + "x" * 90)
        long_path_build = execute(
            [
                sys.executable,
                str(BUILD),
                "--root",
                str(long_root),
                "--source-repo",
                str(SOURCE),
                "--skills-dir",
                str(FIXTURES),
            ]
        )
        if long_path_build.returncode == 0 or b"Unix socket path" not in (
            long_path_build.stderr or long_path_build.stdout
        ):
            raise AssertionError("overlong socket path build did not fail closed")

        broken_lane_source = base / "broken-lane-source"
        shutil.copytree(
            LANE_DIR,
            broken_lane_source,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        (broken_lane_source / "launch_manifest.template.json").write_text("{}\n", encoding="utf-8")
        broken_runtime = base / "broken-runtime"
        broken_build = execute(
            [
                sys.executable,
                str(broken_lane_source / "build_lane.py"),
                "--root",
                str(broken_runtime),
                "--source-repo",
                str(SOURCE),
                "--skills-dir",
                str(FIXTURES),
            ]
        )
        if broken_build.returncode == 0 or b"template key denominator" not in (
            broken_build.stderr or broken_build.stdout
        ):
            raise AssertionError("malformed-template build did not reach the expected failure")
        if (broken_runtime / "disposable-test-signing-key").exists() or (
            broken_runtime / "disposable-test-signing-key.pub"
        ).exists():
            raise AssertionError("failed build retained disposable key files")

        expiry_skills = base / "expiry-skills"
        shutil.copytree(FIXTURES, expiry_skills)
        expiry_runtime = base / "expiry-runtime"
        build(expiry_runtime, expiry_skills, interval=1)
        expiry_time = (datetime.now(timezone.utc) + timedelta(seconds=4)).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
        resign(expiry_runtime, lambda manifest: manifest.__setitem__("expires_at_utc", expiry_time))
        expiry_health = json_result(
            [
                sys.executable,
                str(expiry_runtime / "lane.py"),
                "start",
                "--root",
                str(expiry_runtime),
            ]
        )
        expiry_pid = int(expiry_health["pid"])
        expiry_deadline = time.monotonic() + 12
        while Path(f"/proc/{expiry_pid}").exists() and time.monotonic() < expiry_deadline:
            time.sleep(0.1)
        if Path(f"/proc/{expiry_pid}").exists():
            execute(
                [
                    sys.executable,
                    str(expiry_runtime / "lane.py"),
                    "stop",
                    "--root",
                    str(expiry_runtime),
                ]
            )
            raise AssertionError("component process did not automatically stop at expiry")
        expiry_state = json.loads((expiry_runtime / "LIVE_STATE.json").read_text(encoding="utf-8"))
        if "outside its validity window" not in str(expiry_state.get("stop_reason")):
            raise AssertionError(expiry_state)
        expiry_stop = {
            "status": "PASS_AUTOMATIC_EXPIRY_STOP",
            "pid": expiry_pid,
            "stop_reason": expiry_state["stop_reason"],
        }

        receipt = {
            "status": "PASS_ROUTER_V2_COMPONENT_TEST_LANE_INTEGRATION",
            "build": build_receipt,
            "health": health,
            "queries": query_receipts,
            "invalid_request": refused,
            "stop": stopped,
            "partial_client_stop": partial_client_stop,
            "duplicate_serve": duplicate_serve,
            "automatic_fail_stop": automatic_fail_stop,
            "automatic_expiry_stop": expiry_stop,
            "negative_controls": {
                "catalog_drift": catalog_drift,
                "manifest_signature_tamper": signature_tamper,
                "signed_constraint_change": signed_constraint,
                "runtime_script_drift": script_drift,
                "skills_symlink": "PASS_EXPECTED_BLOCK",
                "skills_special_file": "PASS_EXPECTED_BLOCK",
                "overlong_socket_path": "PASS_EXPECTED_BLOCK",
                "failed_build_key_cleanup": "PASS_KEY_FILES_ABSENT",
            },
        }
        print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
