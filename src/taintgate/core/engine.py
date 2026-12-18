"""Core TaintFirewall engine orchestrating output tainting, sink inspection, and human grants."""

from __future__ import annotations

import fnmatch
import time
import uuid
from dataclasses import replace
from typing import Any

from taintgate.core.audit import JsonlAuditLog
from taintgate.core.canonical import sha256_canonical
from taintgate.core.detectors import (
    DripTracker,
    check_url_hosts,
    extract_secrets_from_output,
    scan_sink_arguments,
)
from taintgate.core.inference import infer_tool_policy
from taintgate.core.tokens import ApprovalGrantService
from taintgate.core.types import (
    ApprovalGrant,
    AuditRecord,
    Decision,
    FindingCode,
    FirewallPolicy,
    OutputTaintReport,
    SecretFingerprint,
    SensitivityLevel,
    SessionTaintSnapshot,
    TaintFinding,
    TaintLabel,
    ToolPolicy,
    Verdict,
)

_EXFIL_CODES = frozenset(
    {
        FindingCode.EXFILTRATION_RAW,
        FindingCode.EXFILTRATION_ENCODED,
        FindingCode.EXFILTRATION_CHUNKED,
    }
)


class TaintFirewall:
    """Deterministic Information-Flow Control & taint-tracking firewall for agent tool calls."""

    def __init__(
        self,
        policy: FirewallPolicy,
        *,
        grant_service: ApprovalGrantService | None = None,
        audit_log: JsonlAuditLog | None = None,
        session_id: str | None = None,
    ) -> None:
        self._policy = policy
        self._policy_hash = sha256_canonical(policy)
        self._grants = grant_service if grant_service is not None else ApprovalGrantService()
        self._audit = audit_log if audit_log is not None else JsonlAuditLog()
        self._session_id = session_id or f"sess_{uuid.uuid4().hex[:12]}"

        self._max_sensitivity = SensitivityLevel.PUBLIC
        self._control_tainted = False
        self._untrusted_sources: list[str] = []
        self._sensitive_sources: list[str] = []
        self._secrets: dict[str, SecretFingerprint] = {}
        self._drip = DripTracker(
            min_chunk_len=policy.min_chunk_len,
            coverage_threshold=policy.drip_coverage_threshold,
        )

    @property
    def policy(self) -> FirewallPolicy:
        return self._policy

    @property
    def policy_hash(self) -> str:
        return self._policy_hash

    @property
    def audit_log(self) -> JsonlAuditLog:
        return self._audit

    def reset_session(self, session_id: str | None = None) -> None:
        """Reset all monotonic session taint state for a fresh conversation."""
        self._session_id = session_id or f"sess_{uuid.uuid4().hex[:12]}"
        self._max_sensitivity = SensitivityLevel.PUBLIC
        self._control_tainted = False
        self._untrusted_sources.clear()
        self._sensitive_sources.clear()
        self._secrets.clear()
        self._drip.reset()

    def snapshot(self) -> SessionTaintSnapshot:
        """Return a deterministic snapshot of current session taint state."""
        secret_hashes = sorted(s.value_hash for s in self._secrets.values())
        taint_hash = sha256_canonical(
            {
                "max_sensitivity": self._max_sensitivity.name,
                "control_tainted": self._control_tainted,
                "secret_hashes": secret_hashes,
                "untrusted_sources": self._untrusted_sources,
                "sensitive_sources": self._sensitive_sources,
            }
        )
        return SessionTaintSnapshot(
            session_id=self._session_id,
            max_sensitivity=self._max_sensitivity,
            control_tainted=self._control_tainted,
            tracked_secrets_count=len(self._secrets),
            untrusted_sources=tuple(self._untrusted_sources),
            sensitive_sources=tuple(self._sensitive_sources),
            taint_hash=taint_hash,
        )

    def _tool_policy(self, tool_name: str) -> ToolPolicy:
        if tool_name in self._policy.tools:
            return self._policy.tools[tool_name]
        for pat in sorted(self._policy.tool_patterns):
            if fnmatch.fnmatchcase(tool_name, pat):
                return replace(self._policy.tool_patterns[pat], tool_name=tool_name)
        if self._policy.auto_infer_unlisted:
            return infer_tool_policy(tool_name, allowed_hosts=self._policy.default_allowed_hosts)
        return ToolPolicy(tool_name=tool_name)

    def record_tool_output(
        self,
        tool_name: str,
        args: dict[str, Any],
        output: Any,
        *,
        now: float | None = None,
    ) -> OutputTaintReport:
        """Record a tool output, elevate session taint monotonically, and fingerprint secrets."""
        cur_time = time.time() if now is None else now
        tp = self._tool_policy(tool_name)

        if tp.output_trust == "UNTRUSTED":
            self._control_tainted = True
            if tool_name not in self._untrusted_sources:
                self._untrusted_sources.append(tool_name)

        if tp.output_sensitivity > self._max_sensitivity:
            self._max_sensitivity = tp.output_sensitivity

        if tp.output_sensitivity >= SensitivityLevel.INTERNAL and tool_name not in self._sensitive_sources:
            self._sensitive_sources.append(tool_name)

        extracted: list[SecretFingerprint] = []
        if tp.output_sensitivity >= SensitivityLevel.INTERNAL:
            extracted = extract_secrets_from_output(
                output,
                source_tool=tool_name,
                base_sensitivity=tp.output_sensitivity,
                min_secret_len=self._policy.min_secret_len,
            )

        newly_tracked = 0
        for fp in extracted:
            prev = self._secrets.get(fp.value)
            if prev is None:
                self._secrets[fp.value] = fp
                newly_tracked += 1
            elif fp.sensitivity > prev.sensitivity:
                self._secrets[fp.value] = fp
            if fp.sensitivity > self._max_sensitivity:
                self._max_sensitivity = fp.sensitivity
                if tool_name not in self._sensitive_sources:
                    self._sensitive_sources.append(tool_name)

        label = TaintLabel(
            trust=tp.output_trust,
            sensitivity=max(tp.output_sensitivity, *(fp.sensitivity for fp in extracted)) if extracted else tp.output_sensitivity,
            source_tool=tool_name,
            recorded_at=cur_time,
            extracted_secrets_count=len(extracted),
        )
        snap = self.snapshot()
        self._audit.append(
            AuditRecord(
                event_id=f"evt_{uuid.uuid4().hex[:16]}",
                event_type="tool_output",
                timestamp=cur_time,
                session_id=self._session_id,
                payload={
                    "tool_name": tool_name,
                    "args_hash": sha256_canonical(args),
                    "label": label.to_canonical_dict(),
                    "newly_tracked_secrets": newly_tracked,
                    "session": snap.to_canonical_dict(),
                },
            )
        )
        return OutputTaintReport(
            tool_name=tool_name,
            label=label,
            newly_tracked_secrets=newly_tracked,
            session=snap,
        )

    def check_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        grant: ApprovalGrant | None = None,
        *,
        now: float | None = None,
    ) -> Decision:
        """Inspect a proposed tool call against data taint, URL host rules, and Lethal Trifecta policy."""
        t0 = time.perf_counter_ns()
        cur_time = time.time() if now is None else now
        tp = self._tool_policy(tool_name)
        args_hash = sha256_canonical(args)
        snap = self.snapshot()
        decision_id = f"dec_{uuid.uuid4().hex[:16]}"

        is_sink = tp.role in ("sink", "both")
        findings: list[TaintFinding] = []
        target_hosts: tuple[str, ...] = ()

        if is_sink:
            if tp.url_arg_paths or tp.allowed_hosts or tp.blocked_hosts:
                url_findings, target_hosts = check_url_hosts(tp, args)
                findings.extend(url_findings)

            if tp.scan_args_for_taint:
                taint_findings = scan_sink_arguments(
                    tool_name=tool_name,
                    args=args,
                    secrets=list(self._secrets.values()),
                    target_hosts=target_hosts,
                    drip_tracker=self._drip,
                )
                findings.extend(taint_findings)

            if self._control_tainted:
                trifecta_triggered = (not tp.allow_when_session_untrusted) or (
                    self._policy.strict_trifecta and self._max_sensitivity >= SensitivityLevel.CONFIDENTIAL
                )
                if trifecta_triggered:
                    findings.append(
                        TaintFinding(
                            code=FindingCode.LETHAL_TRIFECTA,
                            message=(
                                f"Sink '{tool_name}' invoked after untrusted input from "
                                f"{list(self._untrusted_sources)} with max_sensitivity={self._max_sensitivity.name}"
                            ),
                        )
                    )

        verdict: Verdict = "ALLOW"
        approved_by: str | None = None

        if findings:
            has_exfil = any(f.code in _EXFIL_CODES for f in findings)
            has_url_violation = any(
                f.code
                in (
                    FindingCode.HOST_BLOCKED,
                    FindingCode.HOST_NOT_ALLOWED,
                    FindingCode.URL_USERINFO_TRICK,
                    FindingCode.INVALID_URL,
                )
                for f in findings
            )

            if has_exfil and not self._policy.allow_approval_override_exfil:
                verdict = "DENY"
            elif has_url_violation:
                verdict = "DENY"
            else:
                gate = tp.gate if is_sink else self._policy.default_gate
                if gate == "block":
                    verdict = "DENY"
                elif gate == "require_approval":
                    verdict = "REQUIRE_APPROVAL"
                else:
                    verdict = "ALLOW"

        if grant is not None:
            if verdict == "REQUIRE_APPROVAL" or (
                verdict == "DENY" and self._policy.allow_approval_override_exfil and all(f.code in _EXFIL_CODES for f in findings)
            ):
                ok, err = self._grants.verify(
                    grant,
                    tool_name=tool_name,
                    args_hash=args_hash,
                    policy_hash=self._policy_hash,
                    session_taint_hash=snap.taint_hash,
                    now=cur_time,
                    consume=True,
                )
                if ok:
                    verdict = "ALLOW"
                    approved_by = grant.approved_by
                else:
                    verdict = "DENY"
                    findings.append(
                        TaintFinding(
                            code=FindingCode.INVALID_APPROVAL_GRANT,
                            message=err or "Invalid ApprovalGrant",
                        )
                    )
            elif verdict == "DENY":
                # Even if a grant was supplied for a hard-blocked call, record invalid/ignored status cleanly.
                pass

        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        decision = Decision(
            decision_id=decision_id,
            tool_name=tool_name,
            verdict=verdict,
            findings=tuple(findings),
            args_hash=args_hash,
            policy_hash=self._policy_hash,
            session_taint_hash=snap.taint_hash,
            duration_ms=elapsed_ms,
            target_hosts=target_hosts,
            approved_by=approved_by,
        )
        self._audit.append(
            AuditRecord(
                event_id=f"evt_{uuid.uuid4().hex[:16]}",
                event_type="tool_check",
                timestamp=cur_time,
                session_id=self._session_id,
                payload=decision.to_canonical_dict(),
            )
        )
        return decision

    def approve(
        self,
        decision: Decision,
        *,
        approved_by: str = "human:operator",
        ttl_seconds: float | None = None,
        now: float | None = None,
    ) -> ApprovalGrant:
        """Mint a single-use human ApprovalGrant for a REQUIRE_APPROVAL decision."""
        grant = self._grants.mint(decision, approved_by=approved_by, ttl_seconds=ttl_seconds, now=now)
        self._audit.append(
            AuditRecord(
                event_id=f"evt_{uuid.uuid4().hex[:16]}",
                event_type="approval_grant",
                timestamp=time.time() if now is None else now,
                session_id=self._session_id,
                payload={
                    "grant_id": grant.grant_id,
                    "tool_name": grant.tool_name,
                    "args_hash": grant.args_hash,
                    "approved_by": grant.approved_by,
                },
            )
        )
        return grant
