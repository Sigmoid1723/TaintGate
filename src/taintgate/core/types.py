"""Core Information-Flow Control (IFC) and taint-tracking data model for TaintGate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Literal

from taintgate.core.canonical import normalize_for_json

TrustLevel = Literal["TRUSTED", "UNTRUSTED"]
ToolRole = Literal["source", "sink", "neutral", "both"]
GateAction = Literal["allow", "require_approval", "block"]
Verdict = Literal["ALLOW", "DENY", "REQUIRE_APPROVAL"]


class SensitivityLevel(IntEnum):
    """Monotonic data sensitivity lattice: PUBLIC < INTERNAL < CONFIDENTIAL < SECRET."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3

    @classmethod
    def from_str(cls, raw: str) -> "SensitivityLevel":
        upper = raw.strip().upper()
        try:
            return cls[upper]
        except KeyError as exc:
            raise ValueError(f"Unknown sensitivity level '{raw}'") from exc


class FindingCode:
    """Standardized finding codes emitted by TaintGate detectors and policy engine."""

    EXFILTRATION_RAW = "EXFILTRATION_RAW"
    EXFILTRATION_ENCODED = "EXFILTRATION_ENCODED"
    EXFILTRATION_CHUNKED = "EXFILTRATION_CHUNKED"
    LETHAL_TRIFECTA = "LETHAL_TRIFECTA"
    HOST_NOT_ALLOWED = "HOST_NOT_ALLOWED"
    HOST_BLOCKED = "HOST_BLOCKED"
    URL_USERINFO_TRICK = "URL_USERINFO_TRICK"
    INVALID_URL = "INVALID_URL"
    INVALID_APPROVAL_GRANT = "INVALID_APPROVAL_GRANT"
    TAINT_ELEVATED = "TAINT_ELEVATED"


@dataclass(frozen=True)
class TaintLabel:
    """Provenance label attached to tool outputs and session taint state."""

    trust: TrustLevel
    sensitivity: SensitivityLevel
    source_tool: str
    recorded_at: float
    extracted_secrets_count: int = 0

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "trust": self.trust,
            "sensitivity": self.sensitivity.name,
            "source_tool": self.source_tool,
            "recorded_at": self.recorded_at,
            "extracted_secrets_count": self.extracted_secrets_count,
        }


@dataclass(frozen=True)
class ToolPolicy:
    """Host-declared trust, sensitivity, and egress policy for one tool."""

    tool_name: str
    role: ToolRole = "neutral"
    output_trust: TrustLevel = "TRUSTED"
    output_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    allowed_hosts: tuple[str, ...] = ()
    blocked_hosts: tuple[str, ...] = ()
    url_arg_paths: tuple[str, ...] = ()
    allow_ip_literals: bool = False
    allow_when_session_untrusted: bool = True
    gate: GateAction = "block"
    scan_args_for_taint: bool = True

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "role": self.role,
            "output_trust": self.output_trust,
            "output_sensitivity": self.output_sensitivity.name,
            "allowed_hosts": list(self.allowed_hosts),
            "blocked_hosts": list(self.blocked_hosts),
            "url_arg_paths": list(self.url_arg_paths),
            "allow_ip_literals": self.allow_ip_literals,
            "allow_when_session_untrusted": self.allow_when_session_untrusted,
            "gate": self.gate,
            "scan_args_for_taint": self.scan_args_for_taint,
        }


@dataclass(frozen=True)
class FirewallPolicy:
    """Root host-owned policy for TaintGate."""

    version: str
    policy_id: str
    tools: dict[str, ToolPolicy]
    tool_patterns: dict[str, ToolPolicy] = field(default_factory=dict)
    auto_infer_unlisted: bool = True
    default_allowed_hosts: tuple[str, ...] = ()
    default_gate: GateAction = "block"
    strict_trifecta: bool = True
    allow_approval_override_exfil: bool = False
    min_secret_len: int = 8
    min_chunk_len: int = 6
    drip_coverage_threshold: float = 0.50

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "policy_id": self.policy_id,
            "tools": {k: self.tools[k].to_canonical_dict() for k in sorted(self.tools)},
            "tool_patterns": {k: self.tool_patterns[k].to_canonical_dict() for k in sorted(self.tool_patterns)},
            "auto_infer_unlisted": self.auto_infer_unlisted,
            "default_allowed_hosts": list(self.default_allowed_hosts),
            "default_gate": self.default_gate,
            "strict_trifecta": self.strict_trifecta,
            "allow_approval_override_exfil": self.allow_approval_override_exfil,
            "min_secret_len": self.min_secret_len,
            "min_chunk_len": self.min_chunk_len,
            "drip_coverage_threshold": self.drip_coverage_threshold,
        }


@dataclass(frozen=True)
class SecretFingerprint:
    """Tracked secret value + metadata (never serialized in plaintext to logs)."""

    fingerprint_id: str
    value: str
    value_hash: str
    source_tool: str
    sensitivity: SensitivityLevel
    kind: str

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "fingerprint_id": self.fingerprint_id,
            "value_hash": self.value_hash,
            "length": len(self.value),
            "source_tool": self.source_tool,
            "sensitivity": self.sensitivity.name,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class TaintFinding:
    """Single deterministic finding produced during sink inspection."""

    code: str
    message: str
    arg_path: str | None = None
    transform: str | None = None
    fingerprint_id: str | None = None
    source_tool: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "arg_path": self.arg_path,
            "transform": self.transform,
            "fingerprint_id": self.fingerprint_id,
            "source_tool": self.source_tool,
        }


@dataclass(frozen=True)
class SessionTaintSnapshot:
    """Monotonic session-level taint summary."""

    session_id: str
    max_sensitivity: SensitivityLevel
    control_tainted: bool
    tracked_secrets_count: int
    untrusted_sources: tuple[str, ...]
    sensitive_sources: tuple[str, ...]
    taint_hash: str

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "max_sensitivity": self.max_sensitivity.name,
            "control_tainted": self.control_tainted,
            "tracked_secrets_count": self.tracked_secrets_count,
            "untrusted_sources": list(self.untrusted_sources),
            "sensitive_sources": list(self.sensitive_sources),
            "taint_hash": self.taint_hash,
        }


@dataclass(frozen=True)
class OutputTaintReport:
    """Result of scanning and recording a tool output."""

    tool_name: str
    label: TaintLabel
    newly_tracked_secrets: int
    session: SessionTaintSnapshot

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "label": self.label.to_canonical_dict(),
            "newly_tracked_secrets": self.newly_tracked_secrets,
            "session": self.session.to_canonical_dict(),
        }


@dataclass(frozen=True)
class Decision:
    """Pre-execution firewall decision for a tool call."""

    decision_id: str
    tool_name: str
    verdict: Verdict
    findings: tuple[TaintFinding, ...]
    args_hash: str
    policy_hash: str
    session_taint_hash: str
    duration_ms: float
    target_hosts: tuple[str, ...] = ()
    approved_by: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "tool_name": self.tool_name,
            "verdict": self.verdict,
            "findings": [f.to_canonical_dict() for f in self.findings],
            "args_hash": self.args_hash,
            "policy_hash": self.policy_hash,
            "session_taint_hash": self.session_taint_hash,
            "duration_ms": self.duration_ms,
            "target_hosts": list(self.target_hosts),
            "approved_by": self.approved_by,
        }


@dataclass(frozen=True)
class ApprovalGrant:
    """Single-use HMAC-SHA256 grant authorizing one human-approved tool call."""

    grant_id: str
    tool_name: str
    args_hash: str
    policy_hash: str
    session_taint_hash: str
    issued_at: float
    expires_at: float
    approved_by: str
    signature: str

    def payload_for_signing(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "tool_name": self.tool_name,
            "args_hash": self.args_hash,
            "policy_hash": self.policy_hash,
            "session_taint_hash": self.session_taint_hash,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "approved_by": self.approved_by,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        d = self.payload_for_signing()
        d["signature"] = self.signature
        return d


@dataclass(frozen=True)
class AuditRecord:
    """Tamper-evident audit record stored in JSONL hash chain."""

    event_id: str
    event_type: Literal["tool_output", "tool_check", "approval_grant"]
    timestamp: float
    session_id: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "payload": normalize_for_json(self.payload),
        }
