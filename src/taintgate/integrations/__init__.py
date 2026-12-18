"""Multi-provider agent loop integrations for TaintGate."""

from taintgate.integrations.agent_loop import (
    GuardedCallOutcome,
    GuardedToolRunner,
    GuardedTurnResult,
    HumanApprovalDecision,
    normalize_tool_calls,
)

__all__ = [
    "GuardedCallOutcome",
    "GuardedToolRunner",
    "GuardedTurnResult",
    "HumanApprovalDecision",
    "normalize_tool_calls",
]
