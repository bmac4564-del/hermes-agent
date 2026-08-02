from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LANE_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LANE_DIR))

import lane  # noqa: E402


class LaneUnitTests(unittest.TestCase):
    def test_manifest_template_matches_runtime_denominator(self) -> None:
        template = json.loads((LANE_DIR / "launch_manifest.template.json").read_text(encoding="utf-8"))
        self.assertEqual(set(template), lane.MANIFEST_KEYS)
        self.assertEqual(template["constraints"], lane.CONSTRAINTS)
        self.assertEqual(template["schema_version"], lane.SCHEMA)

    def test_sanitized_environment_is_exact(self) -> None:
        home = Path("/tmp/router-v2-component-home")
        environment = lane.sanitized_env(home)
        self.assertEqual(set(environment), lane.SAFE_ENV_NAMES)
        self.assertEqual(environment["HERMES_HOME"], str(home))
        self.assertNotIn("PYTHONPATH", environment)

    def test_catalog_digest_changes_with_skill_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            skill = root / "one" / "SKILL.md"
            skill.parent.mkdir()
            skill.write_text("---\nname: one\ndescription: first\n---\n", encoding="utf-8")
            first = lane.catalog_sha256(root)
            skill.write_text("---\nname: one\ndescription: second\n---\n", encoding="utf-8")
            second = lane.catalog_sha256(root)
            self.assertNotEqual(first, second)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink support required")
    def test_catalog_rejects_file_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.md"
            target.write_text("fixture\n", encoding="utf-8")
            skill_dir = root / "one"
            skill_dir.mkdir()
            os.symlink(target, skill_dir / "SKILL.md")
            with self.assertRaisesRegex(lane.LaneError, "file symlink"):
                lane.catalog_sha256(root)

    def test_network_guard_rejects_inet_socket(self) -> None:
        original_socket = socket.socket
        original_create_connection = socket.create_connection
        try:
            lane.install_network_guard()
            with self.assertRaisesRegex(lane.LaneError, "AF_UNIX"):
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            unix_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            unix_socket.close()
        finally:
            socket.socket = original_socket  # type: ignore[assignment]
            socket.create_connection = original_create_connection  # type: ignore[assignment]

    def test_process_guard_rejects_unlisted_child(self) -> None:
        code = """
import shutil
import subprocess
from pathlib import Path
import lane

git = Path(shutil.which('git')).absolute()
ssh = Path(shutil.which('ssh-keygen')).absolute()
data = {
    'git_executable': str(git),
    'git_executable_sha256': lane.sha256_file(git),
    'ssh_keygen_executable': str(ssh),
    'ssh_keygen_executable_sha256': lane.sha256_file(ssh),
}
lane.install_process_guard(data)
try:
    subprocess.run(['/bin/echo', 'blocked'], check=False)
except lane.LaneError:
    print('PASS_PROCESS_GUARD')
else:
    raise SystemExit('process guard allowed unlisted child')
"""
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(LANE_DIR),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS_PROCESS_GUARD", result.stdout)

    def test_source_workspace_allows_only_lane_directory_changes(self) -> None:
        git_path = shutil.which("git")
        if not git_path:
            self.skipTest("git is required")
        git = Path(git_path)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run([str(git), "init", "-q", str(root)], check=True)
            tracked = root / "agent" / "module.py"
            tracked.parent.mkdir()
            tracked.write_text("VALUE = 1\n", encoding="utf-8")
            lane_file = root / lane.ALLOWED_SOURCE_DIRTY_PREFIX / "fixture.txt"
            lane_file.parent.mkdir(parents=True)
            lane_file.write_text("fixture\n", encoding="utf-8")
            subprocess.run([str(git), "-C", str(root), "add", "."], check=True)
            subprocess.run(
                [
                    str(git),
                    "-C",
                    str(root),
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "user.name=Component Test",
                    "-c",
                    "user.email=component@example.invalid",
                    "commit",
                    "-q",
                    "-m",
                    "fixture",
                ],
                check=True,
            )
            lane.verify_source_workspace(root, git)
            lane_file.write_text("allowed change\n", encoding="utf-8")
            lane.verify_source_workspace(root, git)
            tracked.write_text("VALUE = 2\n", encoding="utf-8")
            with self.assertRaisesRegex(lane.LaneError, "outside the component-lane"):
                lane.verify_source_workspace(root, git)

    def test_socket_path_length_is_bounded(self) -> None:
        short_path = Path("/tmp/router-v2-test.sock")
        lane.validate_socket_path(short_path)
        long_path = Path("/tmp") / ("x" * lane.MAX_UNIX_SOCKET_PATH_BYTES)
        with self.assertRaisesRegex(lane.LaneError, "Unix socket path"):
            lane.validate_socket_path(long_path)

    def test_parse_utc_requires_z_notation(self) -> None:
        parsed = lane.parse_utc("2030-01-01T00:00:00Z", "value")
        offset = parsed.utcoffset()
        self.assertIsNotNone(offset)
        self.assertEqual(offset.total_seconds() if offset is not None else None, 0)
        with self.assertRaises(lane.LaneError):
            lane.parse_utc("2030-01-01T00:00:00+00:00", "value")


if __name__ == "__main__":
    unittest.main()
