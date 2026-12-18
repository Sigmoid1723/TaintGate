"""Tests for canonical JSON, HMAC ApprovalGrants, and hash-chained audit logs."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from taintgate.core.audit import JsonlAuditLog
from taintgate.core.canonical import canonical_dumps, sha256_canonical
from taintgate.core.tokens import ApprovalGrantService
from taintgate.core.types import ApprovalGrant, AuditRecord, Decision


def test_canonical_rejects_nan_and_non_string_keys() -> None:
    with pytest.raises(ValueError):
        canonical_dumps({"x": float("nan")})
    with pytest.raises(TypeError):
        canonical_dumps({1: "a"})  # type: ignore[dict-item]
    assert canonical_dumps({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_approval_grant_mint_verify_replay_tamper_and_expiry() -> None:
    svc = ApprovalGrantService(secret_key=b"0" * 32, default_ttl_seconds=10.0)
    dec = Decision(
        decision_id="dec_1",
        tool_name="send_email",
        verdict="REQUIRE_APPROVAL",
        findings=(),
        args_hash=sha256_canonical({"to": "a@example.com"}),
        policy_hash="pol_h",
        session_taint_hash="taint_h",
        duration_ms=0.5,
    )
    with pytest.raises(ValueError):
        svc.mint(dec, approved_by="policy:auto")

    now = time.time()
    grant = svc.mint(dec, approved_by="human:alice", now=now)

    # Tampered signature fails
    bad_sig = ApprovalGrant(**{**grant.__dict__, "signature": "f" * 64})
    ok, _ = svc.verify(
        bad_sig,
        tool_name="send_email",
        args_hash=dec.args_hash,
        policy_hash="pol_h",
        session_taint_hash="taint_h",
        now=now + 1,
    )
    assert not ok

    # Session taint drift fails
    ok, _ = svc.verify(
        grant,
        tool_name="send_email",
        args_hash=dec.args_hash,
        policy_hash="pol_h",
        session_taint_hash="different_taint",
        now=now + 1,
        consume=False,
    )
    assert not ok

    # Expired fails
    ok, _ = svc.verify(
        grant,
        tool_name="send_email",
        args_hash=dec.args_hash,
        policy_hash="pol_h",
        session_taint_hash="taint_h",
        now=now + 20,
        consume=False,
    )
    assert not ok

    # Valid once, then replay rejected
    ok1, err1 = svc.verify(
        grant,
        tool_name="send_email",
        args_hash=dec.args_hash,
        policy_hash="pol_h",
        session_taint_hash="taint_h",
        now=now + 1,
    )
    assert ok1 and err1 is None
    ok2, _ = svc.verify(
        grant,
        tool_name="send_email",
        args_hash=dec.args_hash,
        policy_hash="pol_h",
        session_taint_hash="taint_h",
        now=now + 2,
    )
    assert not ok2


def test_audit_log_hash_chain_detects_tampering(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = JsonlAuditLog(log_path)
    log.append(AuditRecord("e1", "tool_output", 1.0, "s1", {"tool": "read_env"}))
    log.append(AuditRecord("e2", "tool_check", 2.0, "s1", {"verdict": "ALLOW"}))
    assert log.verify_chain().valid is True

    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["record"]["payload"]["tool"] = "read_public"
    lines[0] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = JsonlAuditLog.verify_file(log_path)
    assert res.valid is False
    assert res.broken_at_seq == 1
