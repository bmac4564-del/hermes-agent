#!/usr/bin/env python3
"""Run unit and end-to-end checks for the component-test lane."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

LANE_DIR = Path(__file__).resolve().parent


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        command,
        cwd=str(LANE_DIR),
        text=True,
        capture_output=True,
        timeout=300,
        check=False,
    )
    if result.returncode != 0:
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        raise SystemExit(result.returncode)
    return result


def main() -> int:
    unit = run(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_*.py",
            "-v",
        ]
    )
    integration = run([sys.executable, "run_integration_test.py"])
    integration_receipt = json.loads(integration.stdout.splitlines()[-1])
    output = {
        "status": "PASS_ROUTER_V2_COMPONENT_TEST_LANE_ALL_TESTS",
        "unit_tests": {
            "status": "PASS",
            "summary": unit.stderr.splitlines()[-1] if unit.stderr.splitlines() else "OK",
        },
        "integration": integration_receipt,
    }
    print(json.dumps(output, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
