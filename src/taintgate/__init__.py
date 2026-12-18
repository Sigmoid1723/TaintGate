"""TaintGate: Zero-dependency deterministic IFC and taint-tracking exfiltration firewall for AI agents."""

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
from taintgate.integrations.agent_loop import (
    GuardedCallOutcome,
    GuardedToolRunner,
    GuardedTurnResult,
    HumanApprovalDecision,
)
from taintgate.mcp.proxy import (
    InProcessMcpUpstream,
    McpTaintProxy,
    SubprocessMcpUpstream,
    serve_stdio_proxy,
)
from taintgate.onboarding import (
    build_mcp_proxy_config,
    guard_tools,
    infer_policy_for_handlers,
    preset_policy,
)

__version__ = "0.2.0"

__all__ = [
    "ApprovalGrant",
    "ApprovalGrantService",
    "AuditChainVerificationResult",
    "Decision",
    "FindingCode",
    "FirewallPolicy",
    "GuardedCallOutcome",
    "GuardedToolRunner",
    "GuardedTurnResult",
    "HumanApprovalDecision",
    "InProcessMcpUpstream",
    "JsonlAuditLog",
    "McpTaintProxy",
    "OutputTaintReport",
    "SensitivityLevel",
    "SessionTaintSnapshot",
    "SubprocessMcpUpstream",
    "TaintFinding",
    "TaintFirewall",
    "TaintLabel",
    "ToolPolicy",
    "__version__",
    "build_mcp_proxy_config",
    "format_decision",
    "grant_from_dict",
    "grant_to_dict",
    "guard_tools",
    "infer_policy_for_handlers",
    "load_policy_file",
    "policy_from_dict",
    "policy_to_dict",
    "preset_policy",
    "serve_stdio_proxy",
]
