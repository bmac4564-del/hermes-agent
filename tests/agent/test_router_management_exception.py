from __future__ import annotations

import copy
import hashlib
import json
import multiprocessing
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent import router_management_exception as management


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(path: Path, value: dict, *, mode: int = 0o444) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    path.chmod(mode)


def _immutable(path: Path, data: bytes = b"evidence\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o444)
    return path


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _fixture(tmp_path: Path, *, seconds: int = 600):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    control_root = tmp_path / "control"
    control_root.mkdir()
    sealed_root = tmp_path / "sealed"
    sealed_root.mkdir()
    documents = tmp_path / "management-documents"
    documents.mkdir()
    nonce_store = tmp_path / "private-nonces"
    nonce_store.mkdir(mode=0o700)

    candidate_commit = "a" * 40
    candidate_tree = "b" * 40
    candidate_root = "a" * 64
    candidate_manifest = workspace / "candidate" / "manifest.json"
    _canonical_json(
        candidate_manifest,
        {
            "schema_version": "router-v2-candidate-manifest-v1",
            "candidate_commit": candidate_commit,
            "candidate_tree": candidate_tree,
            "candidate_root_sha256": candidate_root,
            "files": [{"path": "agent/skill_router.py", "sha256": "e" * 64}],
        },
    )
    controller_path = _immutable(documents / "rollback-controller.py", b"# sandbox only\n")
    live_prestate = documents / "live-prestate.json"
    current_live_prestate = documents / "current-live-prestate.json"
    live_data = {"router_stable_mode": "off", "live_checkout_clean": True}
    _canonical_json(live_prestate, live_data)
    _canonical_json(current_live_prestate, live_data)

    created_at = _timestamp(now - timedelta(seconds=1))
    expires_at = _timestamp(now + timedelta(seconds=seconds))
    policy_sha = "b" * 64
    control_manifest_sha = "c" * 64
    controller_sha = _sha(controller_path)

    scanner = documents / "scanner-receipt.json"
    adjudication = documents / "scanner-adjudication.json"
    _canonical_json(
        scanner,
        {
            "status": management.SCANNER_PASS,
            "approved": True,
            "finding_count": 0,
            "finding_fingerprints": [],
            "normalized_report_sha256": "e" * 64,
            "candidate_manifest_sha256": _sha(candidate_manifest),
            "candidate_root_sha256": candidate_root,
        },
    )
    _canonical_json(
        adjudication,
        {
            "status": management.ADJUDICATION_PASS,
            "approved": True,
            "finding_count": 0,
            "finding_fingerprints": [],
            "normalized_report_sha256": "e" * 64,
            "unresolved_findings": 0,
            "candidate_manifest_sha256": _sha(candidate_manifest),
            "candidate_root_sha256": candidate_root,
        },
    )
    rollback_receipt = documents / "rollback-receipt.json"
    _canonical_json(
        rollback_receipt,
        {
            "status": management.ROLLBACK_PROOF_PASS,
            "rollback_controller_sha256": controller_sha,
            "automatic_rollback": True,
            "config_restored": True,
            "release_restored": True,
            "unit_restored": True,
            "stale_rollback_rejected": True,
            "live_unchanged": True,
            "acceptance_event": False,
            "p_series_eligible": False,
            "promotion_authorized": False,
        },
    )
    monitor = documents / "monitor-status.json"
    monitor_start, monitor_command = management._process_identity(
        os.getpid(), "test monitor"
    )
    timer_start, timer_command = management._process_identity(
        os.getppid(), "test timer"
    )
    _canonical_json(
        monitor,
        {
            "status": management.MONITOR_ARMED,
            "monitor_alive": True,
            "timer_alive": True,
            "rollback_armed": True,
            "expires_at": expires_at,
            "rollback_controller_sha256": controller_sha,
            "monitor_pid": os.getpid(),
            "monitor_start_ticks": monitor_start,
            "monitor_cmdline_sha256": monitor_command,
            "timer_pid": os.getppid(),
            "timer_start_ticks": timer_start,
            "timer_cmdline_sha256": timer_command,
            "acceptance_event": False,
            "p_series_eligible": False,
            "promotion_authorized": False,
        },
    )
    trust = tmp_path / "trust"
    trust.mkdir()
    allowed_signers = _immutable(
        trust / "allowed-signers", b"management ssh-ed25519 AAAATESTONLY\n"
    )
    trust.chmod(0o555)
    signature = _immutable(documents / "exception.json.sig", b"test-signature\n")

    raw = {
        "enabled": True,
        "exception_path": str(documents / "exception.json"),
        "signature_path": str(signature),
        "allowed_signers_path": str(allowed_signers),
        "allowed_signers_sha256": _sha(allowed_signers),
        "principal": "management",
        "nonce": "N" * 48,
        "nonce_store": str(nonce_store),
        "created_at": created_at,
        "expires_at": expires_at,
        "max_duration_seconds": 900,
        "max_sessions": 1,
        "max_turns": 3,
        "allowed_mode": "advisory",
        "allowed_session_ids": ["session-exact"],
        "sealed_packet_root": str(sealed_root),
        "sealed_packet_manifest_sha256": management.PINNED_SEALED_PACKET_MANIFEST_SHA256,
        "sealed_packet_payload_root_sha256": management.PINNED_SEALED_PACKET_PAYLOAD_ROOT_SHA256,
        "sealed_packet_verifier_sha256": "d" * 64,
        "candidate_manifest_path": str(candidate_manifest),
        "candidate_manifest_sha256": _sha(candidate_manifest),
        "candidate_root_sha256": candidate_root,
        "candidate_commit": candidate_commit,
        "candidate_tree": candidate_tree,
        "scanner_receipt_path": str(scanner),
        "scanner_receipt_sha256": _sha(scanner),
        "scanner_adjudication_path": str(adjudication),
        "scanner_adjudication_sha256": _sha(adjudication),
        "rollback_controller_path": str(controller_path),
        "rollback_controller_sha256": controller_sha,
        "sandbox_rollback_receipt_path": str(rollback_receipt),
        "sandbox_rollback_receipt_sha256": _sha(rollback_receipt),
        "live_prestate_path": str(live_prestate),
        "live_prestate_sha256": _sha(live_prestate),
        "current_live_prestate_path": str(current_live_prestate),
        "monitor_status_path": str(monitor),
        "monitor_status_sha256": _sha(monitor),
        "exception_sha256": "0" * 64,
    }
    document = {
        "schema_version": management.EXCEPTION_SCHEMA,
        "authorization_kind": "management_exception",
        "principal": raw["principal"],
        "signature_namespace": management.SIGNATURE_NAMESPACE,
        "exception_path": raw["exception_path"],
        "signature_path": raw["signature_path"],
        "allowed_signers_path": raw["allowed_signers_path"],
        "allowed_signers_sha256": raw["allowed_signers_sha256"],
        "independent_review_waived": True,
        "acceptance_waived": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "transaction_nonce_consumed": False,
        "mode": "advisory",
        "created_at": raw["created_at"],
        "expires_at": raw["expires_at"],
        "max_duration_seconds": raw["max_duration_seconds"],
        "max_sessions": raw["max_sessions"],
        "max_turns": raw["max_turns"],
        "allowed_session_ids": raw["allowed_session_ids"],
        "nonce_store_path": raw["nonce_store"],
        "nonce": raw["nonce"],
        "policy_sha256": policy_sha,
        "control_plane_root": str(control_root),
        "control_plane_manifest_sha256": control_manifest_sha,
        "control_plane_seal_sha256": "1" * 64,
        "control_plane_verifier_sha256": "2" * 64,
        "authority_gate_sha256": "3" * 64,
        "guarded_launcher_sha256": "4" * 64,
        "activation_workspace": str(workspace),
        "candidate_manifest_path": raw["candidate_manifest_path"],
        "candidate_manifest_sha256": raw["candidate_manifest_sha256"],
        "candidate_root_sha256": raw["candidate_root_sha256"],
        "candidate_commit": raw["candidate_commit"],
        "candidate_tree": raw["candidate_tree"],
        "sealed_packet_root": raw["sealed_packet_root"],
        "sealed_packet_manifest_sha256": raw["sealed_packet_manifest_sha256"],
        "sealed_packet_payload_root_sha256": raw["sealed_packet_payload_root_sha256"],
        "sealed_packet_verifier_sha256": raw["sealed_packet_verifier_sha256"],
        "scanner_receipt_path": raw["scanner_receipt_path"],
        "scanner_receipt_sha256": raw["scanner_receipt_sha256"],
        "scanner_adjudication_path": raw["scanner_adjudication_path"],
        "scanner_adjudication_sha256": raw["scanner_adjudication_sha256"],
        "rollback_controller_path": raw["rollback_controller_path"],
        "rollback_controller_sha256": raw["rollback_controller_sha256"],
        "sandbox_rollback_receipt_path": raw["sandbox_rollback_receipt_path"],
        "sandbox_rollback_receipt_sha256": raw["sandbox_rollback_receipt_sha256"],
        "live_prestate_path": raw["live_prestate_path"],
        "current_live_prestate_path": raw["current_live_prestate_path"],
        "live_prestate_sha256": raw["live_prestate_sha256"],
        "monitor_status_path": raw["monitor_status_path"],
        "monitor_status_sha256": raw["monitor_status_sha256"],
    }
    exception = documents / "exception.json"
    _canonical_json(exception, document)
    raw["exception_sha256"] = _sha(exception)
    config = management.normalize_management_exception(raw, mode="advisory")
    outer = {
        "mode": "advisory",
        "policy_sha256": policy_sha,
        "control_plane_manifest_sha256": control_manifest_sha,
        "control_plane_seal_sha256": "1" * 64,
        "control_plane_verifier_sha256": "2" * 64,
        "authority_gate_sha256": "3" * 64,
        "guarded_launcher_sha256": "4" * 64,
        "activation_workspace": str(workspace),
        "control_plane_root": str(control_root),
        "management_exception": config,
    }
    return {
        "now": now,
        "raw": raw,
        "outer": outer,
        "config": config,
        "document": document,
        "exception": exception,
        "signature": signature,
        "signers": allowed_signers,
        "workspace": workspace,
        "nonce_store": nonce_store,
        "controller": controller_path,
        "scanner": scanner,
        "adjudication": adjudication,
        "receipt": rollback_receipt,
        "monitor": monitor,
        "live": current_live_prestate,
    }


def _authorize(fixture, monkeypatch, **overrides):
    monkeypatch.setattr(management, "_verify_signature", lambda *args: None)
    monkeypatch.setattr(management, "_verify_clean_candidate_git", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        management,
        "_verify_sealed_packet",
        lambda config: Path(config["sealed_packet_root"]),
    )
    config = fixture["config"]
    candidate = (
        config["candidate_manifest_sha256"],
        config["candidate_root_sha256"],
        "e" * 64,
        (("agent/skill_router.py", "e" * 64),),
    )
    kwargs = {
        "session_id": "session-exact",
        "turn_id": "turn-1",
        "user_message": "authorized management diagnostic",
        "restored_session": False,
        "verify_control_plane": lambda: {"status": "PASS_CONTROL_PLANE"},
        "verify_candidate": lambda: candidate,
        "now": fixture["now"],
    }
    kwargs.update(overrides)
    return management.authorize_management_exception(fixture["outer"], **kwargs)


def _rewrite_immutable(path: Path, data: bytes) -> None:
    path.chmod(0o644)
    path.write_bytes(data)
    path.chmod(0o444)


def _sealed_packet_fixture(tmp_path: Path):
    root = tmp_path / "sealed-packet-fixture"
    tools = root / "tools"
    tools.mkdir(parents=True)
    payload = root / "payload.txt"
    payload.write_bytes(b"sealed payload\n")
    payload.chmod(0o444)
    payload_root = hashlib.sha256(payload.read_bytes()).hexdigest()
    manifest = {
        "schema_version": "router-real-final-blocker-manifest-v1",
        "payload": [
            {
                "path": "payload.txt",
                "sha256": _sha(payload),
                "mode": 0o444,
            }
        ],
    }
    manifest_path = root / "MANIFEST.json"
    _canonical_json(manifest_path, manifest)
    seal = {
        "schema_version": management.SEALED_PACKET_SCHEMA,
        "classification": management.SEALED_PACKET_CLASSIFICATION,
        "manifest_sha256": _sha(manifest_path),
        "payload_root_sha256": payload_root,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "live_activation_authorized": False,
        "transaction_nonce_consumed": False,
        "review_verdict": "FAIL",
    }
    _canonical_json(root / "PACKET_SEAL.json", seal)
    verifier = tools / "verify_final_blocker.py"
    verifier.write_text(
        """import hashlib, json, os, pathlib, stat
root = pathlib.Path(__file__).resolve().parents[1]
manifest = json.loads((root / 'MANIFEST.json').read_text(encoding='utf-8'))
seal = json.loads((root / 'PACKET_SEAL.json').read_text(encoding='utf-8'))
files = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
expected = {'MANIFEST.json', 'PACKET_SEAL.json', 'tools/verify_final_blocker.py'} | {r['path'] for r in manifest['payload']}
if files != expected:
    raise SystemExit('exact set mismatch')
for row in manifest['payload']:
    path = root / row['path']
    if hashlib.sha256(path.read_bytes()).hexdigest() != row['sha256']:
        raise SystemExit('payload hash mismatch')
    if stat.S_IMODE(path.stat().st_mode) != row['mode']:
        raise SystemExit('payload mode mismatch')
manifest_sha = hashlib.sha256((root / 'MANIFEST.json').read_bytes()).hexdigest()
if manifest_sha != seal['manifest_sha256']:
    raise SystemExit('manifest mismatch')
print(json.dumps({'status': 'PASS_SEALED_REAL_NON_ACCEPTING_REVIEW_BLOCKER', 'manifest_sha256': manifest_sha, 'payload_root_sha256': seal['payload_root_sha256']}, sort_keys=True))
""",
        encoding="utf-8",
    )
    verifier.chmod(0o444)
    tools.chmod(0o555)
    root.chmod(0o555)
    return {
        "sealed_packet_root": str(root),
        "sealed_packet_manifest_sha256": _sha(manifest_path),
        "sealed_packet_payload_root_sha256": payload_root,
        "sealed_packet_verifier_sha256": _sha(verifier),
    }, payload


def test_management_authority_normalizer_refuses_disabled_or_ambiguous_input():
    for raw in ({"enabled": False}, {}, {"enabled": False, "nonce": "unused"}, {"enabled": 0}):
        with pytest.raises(management.ManagementExceptionConfigError):
            management.normalize_management_exception(raw, mode="advisory")


def test_enabled_configuration_is_strict_advisory_and_packet_pinned(tmp_path):
    fixture = _fixture(tmp_path)
    assert fixture["config"]["max_duration_seconds"] == 900
    assert fixture["config"]["max_sessions"] == 1
    assert fixture["config"]["max_turns"] == 3

    mutations = [
        ("allowed_mode", "enforce"),
        ("max_duration_seconds", 901),
        ("max_sessions", 2),
        ("max_turns", 4),
        ("sealed_packet_manifest_sha256", "f" * 64),
        ("sealed_packet_payload_root_sha256", "f" * 64),
        ("candidate_commit", "A" * 40),
        ("candidate_tree", "f" * 39),
    ]
    for key, value in mutations:
        raw = dict(fixture["raw"])
        raw[key] = value
        with pytest.raises(management.ManagementExceptionConfigError):
            management.normalize_management_exception(raw, mode="advisory")
    raw = dict(fixture["raw"])
    raw["unknown_bypass"] = True
    with pytest.raises(management.ManagementExceptionConfigError, match="unknown"):
        management.normalize_management_exception(raw, mode="advisory")


def test_exact_signed_authority_is_always_non_promotional(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)

    decision, token, control, candidate = _authorize(fixture, monkeypatch)

    assert decision == {
        "status": "PASS_MANAGEMENT_BREAK_GLASS_ADVISORY_AUTHORIZED",
        "management_exception": True,
        "independent_review_waived": True,
        "acceptance_event": False,
        "p_series_eligible": False,
        "promotion_authorized": False,
        "mode": "advisory",
    }
    assert token.session_id == "session-exact"
    assert token.candidate_commit == fixture["config"]["candidate_commit"]
    assert token.candidate_tree == fixture["config"]["candidate_tree"]
    assert control["status"] == "PASS_CONTROL_PLANE"
    assert candidate[0] == fixture["config"]["candidate_manifest_sha256"]
    ledgers = list(fixture["nonce_store"].glob("*.management.json"))
    assert len(ledgers) == 1
    ledger = json.loads(ledgers[0].read_text())
    assert ledger["acceptance_event"] is False
    assert ledger["p_series_eligible"] is False
    assert ledger["promotion_authorized"] is False
    assert set(ledger["turns"]) == {"turn-1"}


def test_signed_document_binds_nonce_registry_and_every_evidence_path(tmp_path):
    fixture = _fixture(tmp_path)
    document = json.loads(fixture["exception"].read_text())
    merged = {**fixture["outer"], **fixture["config"]}
    for key, replacement in (
        ("nonce_store", str(tmp_path / "fresh-replay-ledger.json")),
        ("sealed_packet_root", str(tmp_path / "copied-packet")),
        ("candidate_commit", "c" * 40),
        ("candidate_tree", "d" * 40),
        ("rollback_controller_path", str(tmp_path / "replacement-controller.py")),
        ("current_live_prestate_path", str(tmp_path / "stale-live-witness.json")),
    ):
        changed = dict(merged)
        changed[key] = replacement
        with pytest.raises(management.ManagementExceptionError, match="binding mismatch"):
            management._validate_document(changed, document)


def test_clean_candidate_git_binds_commit_tree_and_rejects_dirty_state(tmp_path):
    repo = tmp_path / "release"
    repo.mkdir()

    def git(*args):
        result = subprocess.run(
            ["/usr/bin/git", "-C", str(repo), *args],
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    git("init", "-q")
    git("config", "user.name", "Router Test")
    git("config", "user.email", "router-test@example.invalid")
    (repo / "candidate.py").write_text("BOUND = True\n", encoding="utf-8")
    git("add", "candidate.py")
    git("commit", "-q", "-m", "candidate")
    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")

    management._verify_clean_candidate_git(
        repo,
        expected_commit=commit,
        expected_tree=tree,
    )
    with pytest.raises(management.ManagementExceptionError, match="commit mismatch"):
        management._verify_clean_candidate_git(
            repo,
            expected_commit="f" * 40,
            expected_tree=tree,
        )
    with pytest.raises(management.ManagementExceptionError, match="tree mismatch"):
        management._verify_clean_candidate_git(
            repo,
            expected_commit=commit,
            expected_tree="f" * 40,
        )

    (repo / "untracked.py").write_text("DIRTY = True\n", encoding="utf-8")
    with pytest.raises(management.ManagementExceptionError, match="worktree is dirty"):
        management._verify_clean_candidate_git(
            repo,
            expected_commit=commit,
            expected_tree=tree,
        )


def test_exact_retry_is_idempotent_and_changed_retry_is_replay(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    _authorize(fixture, monkeypatch)
    _authorize(fixture, monkeypatch)
    ledger_path = next(fixture["nonce_store"].glob("*.management.json"))
    assert len(json.loads(ledger_path.read_text())["turns"]) == 1

    with pytest.raises(management.ManagementExceptionError, match="changed exact retry"):
        _authorize(fixture, monkeypatch, user_message="changed message")


def test_one_session_three_turn_budget_and_restored_acquisition(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    for turn in ("turn-1", "turn-2", "turn-3"):
        _authorize(fixture, monkeypatch, turn_id=turn, user_message=turn)
    with pytest.raises(management.ManagementExceptionError, match="budget exhausted"):
        _authorize(fixture, monkeypatch, turn_id="turn-4", user_message="turn-4")
    with pytest.raises(management.ManagementExceptionError, match="session scope"):
        _authorize(fixture, monkeypatch, session_id="another-session")

    fresh = _fixture(tmp_path / "fresh")
    with pytest.raises(management.ManagementExceptionError, match="restored session"):
        _authorize(fresh, monkeypatch, restored_session=True)
    assert not list(fresh["nonce_store"].glob("*.management.json"))


def test_time_window_is_not_future_expired_or_overlong(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    with pytest.raises(management.ManagementExceptionError, match="not yet valid"):
        _authorize(
            fixture,
            monkeypatch,
            now=fixture["now"] - timedelta(minutes=1),
        )

    fixture = _fixture(tmp_path / "expired", seconds=1)
    with pytest.raises(management.ManagementExceptionError, match="expired"):
        _authorize(
            fixture,
            monkeypatch,
            now=fixture["now"] + timedelta(seconds=2),
        )

    with pytest.raises(management.ManagementExceptionConfigError, match="overlong"):
        _fixture(tmp_path / "overlong", seconds=901)


def test_document_cannot_assert_acceptance_p_series_promotion_or_transaction_nonce(tmp_path):
    fixture = _fixture(tmp_path)
    merged = {**fixture["outer"], **fixture["config"]}
    for key in (
        "acceptance_event",
        "p_series_eligible",
        "promotion_authorized",
        "transaction_nonce_consumed",
    ):
        document = dict(fixture["document"])
        document[key] = True
        with pytest.raises(management.ManagementExceptionError, match=key):
            management._validate_document(merged, document)


def test_sealed_packet_fixture_recomputes_exact_pass(tmp_path):
    config, _payload = _sealed_packet_fixture(tmp_path)
    assert management._verify_sealed_packet(config) == Path(config["sealed_packet_root"])


@pytest.mark.parametrize("mutation", ["byte", "mode", "path", "symlink"])
def test_sealed_packet_byte_mode_path_and_symlink_mutations_fail_closed(tmp_path, mutation):
    config, payload = _sealed_packet_fixture(tmp_path)
    root = Path(config["sealed_packet_root"])
    if mutation == "byte":
        _rewrite_immutable(payload, b"mutated sealed payload\n")
    elif mutation == "mode":
        payload.chmod(0o400)
    elif mutation == "path":
        root.chmod(0o755)
        payload.rename(root / "renamed-payload.txt")
        root.chmod(0o555)
    else:
        link = tmp_path / "sealed-packet-symlink"
        link.symlink_to(root, target_is_directory=True)
        config["sealed_packet_root"] = str(link)

    with pytest.raises(management.ManagementExceptionError):
        management._verify_sealed_packet(config)


def test_real_ssh_signature_verification_and_wrong_signer_rejection(tmp_path):
    document = tmp_path / "exception.json"
    document.write_text('{"signed":"test-only"}\n', encoding="utf-8")
    key = tmp_path / "management-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
    )
    subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "sign",
            "-f",
            str(key),
            "-n",
            management.SIGNATURE_NAMESPACE,
            str(document),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    signature = Path(f"{document}.sig")
    public = Path(f"{key}.pub").read_text().strip()
    signers = tmp_path / "allowed-signers"
    signers.write_text(f"management {public}\n", encoding="utf-8")

    management._verify_signature(document, signature, signers, "management")

    with pytest.raises(management.ManagementExceptionError, match="signature verification failed"):
        management._verify_signature(document, signature, signers, "other-principal")
    other_key = tmp_path / "other-key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other_key)],
        check=True,
    )
    signers.write_text(f"management {Path(f'{other_key}.pub').read_text().strip()}\n")
    with pytest.raises(management.ManagementExceptionError, match="signature verification failed"):
        management._verify_signature(document, signature, signers, "management")


@pytest.mark.parametrize("evidence", ["scanner", "adjudication", "receipt", "monitor", "live", "controller"])
def test_any_bound_evidence_byte_drift_refuses_authority(tmp_path, monkeypatch, evidence):
    fixture = _fixture(tmp_path)
    _rewrite_immutable(fixture[evidence], b"drift\n")

    with pytest.raises(management.ManagementExceptionError, match="hash mismatch"):
        _authorize(fixture, monkeypatch)


def test_adjudicated_nonzero_scanner_findings_are_exactly_bound(tmp_path):
    fixture = _fixture(tmp_path)
    fingerprints = ["1" * 64, "2" * 64]
    scanner = json.loads(fixture["scanner"].read_text())
    scanner.update(
        {
            "finding_count": 2,
            "finding_fingerprints": fingerprints,
            "normalized_report_sha256": "3" * 64,
        }
    )
    adjudication = json.loads(fixture["adjudication"].read_text())
    adjudication.update(
        {
            "finding_count": 2,
            "finding_fingerprints": fingerprints,
            "normalized_report_sha256": "3" * 64,
        }
    )
    _rewrite_immutable(
        fixture["scanner"],
        (json.dumps(scanner, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    _rewrite_immutable(
        fixture["adjudication"],
        (json.dumps(adjudication, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    config = dict(fixture["config"])
    config["scanner_receipt_sha256"] = _sha(fixture["scanner"])
    config["scanner_adjudication_sha256"] = _sha(fixture["adjudication"])
    management._validate_scanner_evidence(config)


def test_semantic_evidence_failures_are_rejected(tmp_path):
    fixture = _fixture(tmp_path)
    config = fixture["config"]
    scanner = json.loads(fixture["scanner"].read_text())
    scanner["finding_count"] = 1
    scanner["finding_fingerprints"] = ["4" * 64]
    _rewrite_immutable(
        fixture["scanner"],
        (json.dumps(scanner, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    changed = dict(config)
    changed["scanner_receipt_sha256"] = _sha(fixture["scanner"])
    with pytest.raises(management.ManagementExceptionError, match="finding_count"):
        management._validate_scanner_evidence(changed)

    monitor = json.loads(fixture["monitor"].read_text())
    monitor["monitor_alive"] = False
    _rewrite_immutable(
        fixture["monitor"],
        (json.dumps(monitor, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    changed = dict(config)
    changed["monitor_status_sha256"] = _sha(fixture["monitor"])
    with pytest.raises(management.ManagementExceptionError, match="monitor_alive"):
        management._validate_monitor(changed, now=fixture["now"])

    receipt = json.loads(fixture["receipt"].read_text())
    receipt["live_unchanged"] = False
    _rewrite_immutable(
        fixture["receipt"],
        (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    changed = dict(config)
    changed["sandbox_rollback_receipt_sha256"] = _sha(fixture["receipt"])
    with pytest.raises(management.ManagementExceptionError, match="live_unchanged"):
        management._validate_rollback(changed)


def test_dead_or_reused_monitor_and_timer_processes_are_rejected(tmp_path):
    for role, mutation in (
        ("monitor", {"monitor_pid": 2_000_000_000}),
        ("timer", {"timer_start_ticks": "wrong-start"}),
        ("monitor", {"monitor_cmdline_sha256": "0" * 64}),
    ):
        fixture = _fixture(tmp_path / f"{role}-{next(iter(mutation))}")
        status = json.loads(fixture["monitor"].read_text())
        status.update(mutation)
        _rewrite_immutable(
            fixture["monitor"],
            (json.dumps(status, sort_keys=True, separators=(",", ":")) + "\n").encode(),
        )
        changed = dict(fixture["config"])
        changed["monitor_status_sha256"] = _sha(fixture["monitor"])
        with pytest.raises(management.ManagementExceptionError, match=role):
            management._validate_monitor(changed, now=fixture["now"])


def test_candidate_mismatch_and_wrong_outer_mode_refuse(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    candidate = lambda: ("f" * 64, "a" * 64, "e" * 64, ())
    with pytest.raises(management.ManagementExceptionError, match="candidate"):
        _authorize(fixture, monkeypatch, verify_candidate=candidate)

    fixture["outer"]["mode"] = "enforce"
    with pytest.raises(management.ManagementExceptionError, match="advisory"):
        _authorize(fixture, monkeypatch)


def test_runtime_revalidation_catches_expiry_monitor_live_and_nonce_drift(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    _decision, token, _control, _candidate = _authorize(fixture, monkeypatch)
    management.revalidate_management_runtime(token, now=fixture["now"])

    with pytest.raises(management.ManagementExceptionError, match="expired during turn"):
        management.revalidate_management_runtime(
            token, now=fixture["now"] + timedelta(minutes=20)
        )

    monitor_original = fixture["monitor"].read_bytes()
    monitor = json.loads(monitor_original)
    monitor["timer_alive"] = False
    _rewrite_immutable(
        fixture["monitor"],
        (json.dumps(monitor, sort_keys=True, separators=(",", ":")) + "\n").encode(),
    )
    with pytest.raises(management.ManagementExceptionError, match="hash mismatch"):
        management.revalidate_management_runtime(token, now=fixture["now"])

    # Restore monitor, then prove current-live-prestate drift independently.
    _rewrite_immutable(fixture["monitor"], monitor_original)
    _rewrite_immutable(fixture["live"], b"live prestate drift\n")
    with pytest.raises(management.ManagementExceptionError, match="hash mismatch"):
        management.revalidate_management_runtime(token, now=fixture["now"])


def test_runtime_nonce_ledger_drift_is_refused(tmp_path, monkeypatch):
    fixture = _fixture(tmp_path)
    _decision, token, _control, _candidate = _authorize(fixture, monkeypatch)
    ledger = Path(token.nonce_path)
    data = json.loads(ledger.read_text())
    data["turns"].pop("turn-1")
    management._atomic_json_replace(ledger, data)

    with pytest.raises(management.ManagementExceptionError, match="turn budget ledger"):
        management.revalidate_management_runtime(token, now=fixture["now"])


def _concurrent_claim(config: dict, workspace: str, session: str, message: str, queue) -> None:
    try:
        management._claim_nonce(
            config,
            roots=(Path(workspace),),
            session_id=session,
            turn_id="same-turn",
            user_message=message,
            restored_session=False,
        )
    except Exception as exc:
        queue.put(("error", str(exc)))
    else:
        queue.put(("ok", message))


def test_concurrent_changed_retry_has_one_atomic_winner(tmp_path):
    fixture = _fixture(tmp_path)
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    processes = [
        ctx.Process(
            target=_concurrent_claim,
            args=(
                fixture["config"],
                str(fixture["workspace"]),
                "session-exact",
                message,
                queue,
            ),
        )
        for message in ("message-a", "message-b")
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(5)
        assert process.exitcode == 0
    outcomes = [queue.get(timeout=1), queue.get(timeout=1)]
    assert sorted(status for status, _detail in outcomes) == ["error", "ok"]
    assert "changed exact retry refused" in next(
        detail for status, detail in outcomes if status == "error"
    )
