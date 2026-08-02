#!/usr/bin/env python3
"""Observe one OpenAI-compatible provider response without retaining credentials."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

_ALLOWED_ENDPOINTS = {
    "openrouter": ("openrouter.ai", "/api/v1/chat/completions"),
    "openai": ("api.openai.com", "/v1/chat/completions"),
}
_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _exclusive_json(path: Path, value: Any) -> None:
    if not path.is_absolute() or path.exists() or path.parent.is_symlink():
        raise RuntimeError(f"output must be a new absolute file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)


def _load_key(name: str) -> str:
    if not _ENV_RE.fullmatch(name):
        raise RuntimeError("invalid key environment variable name")
    value = os.environ.get(name, "")
    if not value:
        from hermes_cli.config import load_env

        snapshot = load_env()
        value = str(snapshot.get(name) or "") if isinstance(snapshot, dict) else ""
    if not value:
        raise RuntimeError(f"credential metadata unavailable for {name}")
    return value


def _load_prompt(path: Path) -> str:
    if not path.is_absolute() or path.is_symlink():
        raise RuntimeError("prompt-file must be an absolute non-symlink file")
    resolved = path.resolve(strict=True)
    if not resolved.is_file() or resolved.stat().st_size > 16 * 1024:
        raise RuntimeError("prompt-file must be a regular file no larger than 16 KiB")
    prompt = resolved.read_text(encoding="utf-8", errors="strict").strip()
    if not prompt:
        raise RuntimeError("prompt-file cannot be empty")
    return prompt


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", choices=sorted(_ALLOWED_ENDPOINTS), required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--key-env", required=True)
    parser.add_argument("--request-id", required=True)
    parser.add_argument("--prompt-file", type=Path, required=True)
    parser.add_argument("--request-output", type=Path, required=True)
    parser.add_argument("--response-output", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    parsed = urllib.parse.urlparse(args.endpoint)
    expected_host, expected_path = _ALLOWED_ENDPOINTS[args.provider]
    if parsed.scheme != "https" or parsed.hostname != expected_host or parsed.path != expected_path:
        raise RuntimeError("endpoint is not the exact allowlisted HTTPS provider path")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise RuntimeError("endpoint credentials/query/fragment are forbidden")
    if not args.model.strip() or not args.request_id.strip():
        raise RuntimeError("model and request-id must be non-empty")
    prompt = _load_prompt(args.prompt_file)
    if not 1 <= args.timeout_seconds <= 300:
        raise RuntimeError("timeout must be between 1 and 300 seconds")

    request_payload = {
        "request_id": args.request_id,
        "model": args.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 32,
        "temperature": 0,
    }
    _exclusive_json(args.request_output.resolve(), request_payload)
    request_bytes = json.dumps(
        {key: value for key, value in request_payload.items() if key != "request_id"},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        args.endpoint,
        data=request_bytes,
        method="POST",
        headers={
            "Authorization": f"Bearer {_load_key(args.key_env)}",
            "Content-Type": "application/json",
            "User-Agent": "hermes-router-authority-observer/1",
            "X-Title": "Hermes Router Authority Observer",
        },
    )
    try:
        with urllib.request.urlopen(
            request,
            timeout=args.timeout_seconds,
            context=ssl.create_default_context(),
        ) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
            if len(raw) > 4 * 1024 * 1024:
                raise RuntimeError("provider response exceeded 4 MiB")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"provider HTTP {exc.code}; response body redacted") from exc
    parsed_response = json.loads(raw.decode("utf-8", errors="strict"))
    if not isinstance(parsed_response, dict):
        raise RuntimeError("provider response must be a JSON object")
    required = ("id", "model", "object", "choices")
    if any(key not in parsed_response for key in required):
        raise RuntimeError("provider response lacks id/model/object/choices semantics")
    if parsed_response.get("object") != "chat.completion":
        raise RuntimeError("provider response object must be chat.completion")
    if not isinstance(parsed_response.get("choices"), list):
        raise RuntimeError("provider response choices must be a list")
    _exclusive_json(args.response_output.resolve(), parsed_response)
    print(
        json.dumps(
            {
                "status": "PASS_PROVIDER_RESPONSE_CAPTURED",
                "provider": args.provider,
                "requested_model": args.model,
                "served_model": str(parsed_response.get("model") or ""),
                "response_id": str(parsed_response.get("id") or ""),
                "object": parsed_response.get("object"),
                "request_sha256": _sha(args.request_output.resolve()),
                "response_sha256": _sha(args.response_output.resolve()),
                "credential_retained": False,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
