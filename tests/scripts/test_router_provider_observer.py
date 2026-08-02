from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "router_stable_provider_observer.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("router_stable_provider_observer_test", MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_observer_refuses_non_allowlisted_endpoint_before_network(monkeypatch, tmp_path):
    module = _load_module()
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("return ok\n", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(MODULE_PATH),
            "--provider",
            "openrouter",
            "--model",
            "test/model",
            "--endpoint",
            "https://example.com/api/v1/chat/completions",
            "--key-env",
            "TEST_KEY",
            "--request-id",
            "request-1",
            "--prompt-file",
            str(prompt),
            "--request-output",
            str(tmp_path / "request.json"),
            "--response-output",
            str(tmp_path / "response.json"),
        ],
    )
    with pytest.raises(RuntimeError, match="allowlisted"):
        module.main()
    assert not (tmp_path / "request.json").exists()
    assert not (tmp_path / "response.json").exists()


def test_exclusive_json_never_overwrites(tmp_path):
    module = _load_module()
    path = tmp_path / "record.json"
    module._exclusive_json(path, {"credential_retained": False})
    assert json.loads(path.read_text(encoding="utf-8")) == {"credential_retained": False}
    with pytest.raises(RuntimeError, match="new absolute file"):
        module._exclusive_json(path, {"changed": True})


def test_observer_source_never_persists_authorization_header():
    text = MODULE_PATH.read_text(encoding="utf-8")
    assert "Authorization" in text
    assert "request_payload" in text
    assert '"Authorization"' not in text.split("request_payload =", 1)[1].split("_exclusive_json", 1)[0]
    assert "credential_retained\": False" in text
    assert 'parser.add_argument("--prompt"' not in text
    assert 'parser.add_argument("--prompt-file"' in text
    assert "exc.read(" not in text
    assert "response body redacted" in text
