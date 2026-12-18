"""Human-readable formatting for TaintGate firewall decisions."""

from __future__ import annotations

from taintgate.core.types import Decision


def format_decision(decision: Decision) -> str:
    """Format a Decision as a concise human-readable summary."""
    hosts = f" hosts={list(decision.target_hosts)}" if decision.target_hosts else ""
    header = (
        f"Tool: {decision.tool_name} | Verdict: {decision.verdict} | "
        f"Duration: {decision.duration_ms:.2f} ms{hosts}"
    )
    if not decision.findings:
        return header
    lines = [header, "Findings:"]
    for f in decision.findings:
        details: list[str] = []
        if f.arg_path:
            details.append(f"arg={f.arg_path}")
        if f.transform:
            details.append(f"transform={f.transform}")
        if f.source_tool:
            details.append(f"source={f.source_tool}")
        suffix = f" ({', '.join(details)})" if details else ""
        lines.append(f"  - [{f.code}] {f.message}{suffix}")
    return "\n".join(lines)
