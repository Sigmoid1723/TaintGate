"""Single-use HMAC-SHA256 ApprovalGrant minting and verification."""

from __future__ import annotations

import secrets
import time
import uuid

from taintgate.core.canonical import constant_time_equals, hmac_sha256_canonical
from taintgate.core.types import ApprovalGrant, Decision


class ApprovalGrantService:
    """Host-owned single-use HMAC-SHA256 grant service bound to tool, args, policy, and session taint."""

    def __init__(
        self,
        secret_key: bytes | None = None,
        default_ttl_seconds: float = 120.0,
    ) -> None:
        self._secret_key = secret_key if secret_key is not None else secrets.token_bytes(32)
        self._default_ttl = default_ttl_seconds
        self._consumed: set[str] = set()

    def mint(
        self,
        decision: Decision,
        *,
        approved_by: str = "human:operator",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> ApprovalGrant:
        """Mint a single-use ApprovalGrant for a Decision."""
        if not approved_by.startswith("human:"):
            raise ValueError("ApprovalGrant requires approved_by with 'human:' prefix")
        issued = time.time() if now is None else now
        ttl = self._default_ttl if ttl_seconds is None else ttl_seconds
        unsigned = ApprovalGrant(
            grant_id=f"grant_{uuid.uuid4().hex}",
            tool_name=decision.tool_name,
            args_hash=decision.args_hash,
            policy_hash=decision.policy_hash,
            session_taint_hash=decision.session_taint_hash,
            issued_at=issued,
            expires_at=issued + ttl,
            approved_by=approved_by,
            signature="",
        )
        sig = hmac_sha256_canonical(self._secret_key, unsigned.payload_for_signing())
        return ApprovalGrant(
            grant_id=unsigned.grant_id,
            tool_name=unsigned.tool_name,
            args_hash=unsigned.args_hash,
            policy_hash=unsigned.policy_hash,
            session_taint_hash=unsigned.session_taint_hash,
            issued_at=unsigned.issued_at,
            expires_at=unsigned.expires_at,
            approved_by=unsigned.approved_by,
            signature=sig,
        )

    def verify(
        self,
        grant: ApprovalGrant,
        *,
        tool_name: str,
        args_hash: str,
        policy_hash: str,
        session_taint_hash: str,
        now: float | None = None,
        consume: bool = True,
    ) -> tuple[bool, str | None]:
        """Verify HMAC signature, expiry, single-use status, and context bindings."""
        cur_time = time.time() if now is None else now
        if grant.grant_id in self._consumed:
            return False, f"ApprovalGrant '{grant.grant_id}' has already been consumed"
        if cur_time > grant.expires_at:
            return False, f"ApprovalGrant '{grant.grant_id}' has expired"
        if not grant.approved_by.startswith("human:"):
            return False, "ApprovalGrant must be approved by a 'human:' principal"

        expected_sig = hmac_sha256_canonical(self._secret_key, grant.payload_for_signing())
        if not constant_time_equals(expected_sig, grant.signature):
            return False, "Invalid ApprovalGrant signature"
        if grant.tool_name != tool_name:
            return False, f"ApprovalGrant bound to tool '{grant.tool_name}', got '{tool_name}'"
        if grant.args_hash != args_hash:
            return False, "ApprovalGrant args_hash mismatch"
        if grant.policy_hash != policy_hash:
            return False, "ApprovalGrant policy_hash mismatch"
        if grant.session_taint_hash != session_taint_hash:
            return False, "ApprovalGrant session_taint_hash mismatch (session taint changed)"

        if consume:
            self._consumed.add(grant.grant_id)
        return True, None
