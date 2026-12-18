"""Core IFC and taint-tracking engine for TaintGate."""

from taintgate.core.audit import AuditChainVerificationResult, JsonlAuditLog
from taintgate.core.engine import TaintFirewall
from taintgate.core.preview import format_decision
from taintgate.core.serialization import (
    grant_from_dict,
    grant_to_dict,
    load_policy_file,
    policy_from_dict,
    policy_to_dict,
)
from taintgate.core.tokens import ApprovalGrantService
from taintgate.core.types import (
    ApprovalGrant,
    Decision,
    FindingCode,
    FirewallPolicy,
    OutputTaintReport,
    SensitivityLevel,
    SessionTaintSnapshot,
    TaintFinding,
    TaintLabel,
    ToolPolicy,
)

__all__ = [
    "ApprovalGrant",
    "ApprovalGrantService",
    "AuditChainVerificationResult",
    "Decision",
    "FindingCode",
    "FirewallPolicy",
    "JsonlAuditLog",
    "OutputTaintReport",
    "SensitivityLevel",
    "SessionTaintSnapshot",
    "TaintFinding",
    "TaintFirewall",
    "TaintLabel",
    "ToolPolicy",
    "format_decision",
    "grant_from_dict",
    "grant_to_dict",
    "load_policy_file",
    "policy_from_dict",
    "policy_to_dict",
]
