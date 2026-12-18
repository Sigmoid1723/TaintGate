"""Zero-dependency GuardedToolRunner for OpenAI, Anthropic, and MCP agent tool-call loops."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from taintgate.core.canonical import canonical_dumps
from taintgate.core.engine import TaintFirewall
from taintgate.core.types import Decision, TaintFinding


@dataclass(frozen=True)
class HumanApprovalDecision:
    """Host/human approval decision returned from on_approval callback."""

    approved: bool
    approved_by: str = "human:operator"
    reason: str | None = None


@dataclass(frozen=True)
class GuardedCallOutcome:
    """Outcome for one normalized tool call executed through GuardedToolRunner."""

    call_id: str
    tool_name: str
    verdict: str
    executed: bool
    output: Any = None
    findings: tuple[TaintFinding, ...] = ()
    error: str | None = None

    def _payload(self) -> dict[str, Any]:
        if self.executed and self.error is None:
            if isinstance(self.output, dict):
                return self.output
            return {"output": self.output}
        return {
            "verdict": self.verdict,
            "blocked": not self.executed,
            "findings": [f.to_canonical_dict() for f in self.findings],
            "error": self.error,
        }


@dataclass(frozen=True)
class GuardedTurnResult:
    """Aggregate turn result with OpenAI and Anthropic tool-response formatters."""

    outcomes: tuple[GuardedCallOutcome, ...]

    @property
    def all_executed(self) -> bool:
        return all(o.executed for o in self.outcomes)

    def to_openai_tool_messages(self) -> list[dict[str, Any]]:
        return [
            {
                "role": "tool",
                "tool_call_id": o.call_id,
                "content": canonical_dumps(o._payload()),
            }
            for o in self.outcomes
        ]

    def to_anthropic_tool_results(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "tool_result",
                "tool_use_id": o.call_id,
                "content": canonical_dumps(o._payload()),
                "is_error": not o.executed or o.error is not None,
            }
            for o in self.outcomes
        ]


def normalize_tool_calls(tool_calls: Sequence[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    """Normalize OpenAI, Anthropic, or MCP tool calls into (call_id, tool_name, arguments)."""
    normalized: list[tuple[str, str, dict[str, Any]]] = []
    for idx, tc in enumerate(tool_calls):
        if "function" in tc and isinstance(tc["function"], dict):
            fn = tc["function"]
            name = fn.get("name")
            raw_args = fn.get("arguments", {})
            args = (
                json.loads(raw_args)
                if isinstance(raw_args, str) and raw_args.strip()
                else ({} if isinstance(raw_args, str) else raw_args)
            )
            call_id = str(tc.get("id") or f"call_{idx + 1}")
        elif tc.get("type") == "tool_use" or "input" in tc:
            name = tc.get("name")
            args = tc.get("input", {})
            call_id = str(tc.get("id") or f"toolu_{idx + 1}")
        else:
            name = tc.get("name")
            raw_args = tc.get("arguments", {})
            args = (
                json.loads(raw_args)
                if isinstance(raw_args, str) and raw_args.strip()
                else ({} if isinstance(raw_args, str) else raw_args)
            )
            call_id = str(tc.get("id") or tc.get("step_id") or f"step_{idx + 1}")

        if not isinstance(name, str) or not name:
            raise ValueError(f"Tool call at index {idx} is missing a valid tool name")
        if not isinstance(args, dict):
            raise ValueError(f"Arguments for tool '{name}' must decode to a JSON object")
        normalized.append((call_id, name, args))
    return normalized


class GuardedToolRunner:
    """Drop-in IFC & taint-tracking guard for OpenAI, Anthropic, and MCP agent tool loops."""

    def __init__(
        self,
        firewall: TaintFirewall,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        *,
        on_approval: Callable[[Decision, dict[str, Any]], HumanApprovalDecision] | None = None,
    ) -> None:
        self._firewall = firewall
        self._handlers = dict(handlers)
        self._on_approval = on_approval

    @property
    def firewall(self) -> TaintFirewall:
        return self._firewall

    def run_turn(self, tool_calls: Sequence[dict[str, Any]]) -> GuardedTurnResult:
        """Check, optionally approve, execute, and record outputs for a batch of tool calls."""
        parsed = normalize_tool_calls(tool_calls)
        outcomes: list[GuardedCallOutcome] = []

        for call_id, name, args in parsed:
            handler = self._handlers.get(name)
            if handler is None:
                outcomes.append(
                    GuardedCallOutcome(
                        call_id=call_id,
                        tool_name=name,
                        verdict="DENY",
                        executed=False,
                        error=f"Unregistered tool handler '{name}'",
                    )
                )
                continue

            decision = self._firewall.check_tool_call(name, args)
            if decision.verdict == "REQUIRE_APPROVAL" and self._on_approval is not None:
                approval = self._on_approval(decision, args)
                if approval.approved:
                    grant = self._firewall.approve(decision, approved_by=approval.approved_by)
                    decision = self._firewall.check_tool_call(name, args, grant=grant)
                else:
                    outcomes.append(
                        GuardedCallOutcome(
                            call_id=call_id,
                            tool_name=name,
                            verdict="DENY",
                            executed=False,
                            findings=decision.findings,
                            error=approval.reason or "Approval declined by host/operator",
                        )
                    )
                    continue

            if decision.verdict != "ALLOW":
                outcomes.append(
                    GuardedCallOutcome(
                        call_id=call_id,
                        tool_name=name,
                        verdict=decision.verdict,
                        executed=False,
                        findings=decision.findings,
                        error=decision.findings[0].message if decision.findings else f"Blocked ({decision.verdict})",
                    )
                )
                continue

            try:
                out = handler(args)
            except Exception as exc:
                outcomes.append(
                    GuardedCallOutcome(
                        call_id=call_id,
                        tool_name=name,
                        verdict="ALLOW",
                        executed=True,
                        error=str(exc),
                    )
                )
                continue

            self._firewall.record_tool_output(name, args, out)
            outcomes.append(
                GuardedCallOutcome(
                    call_id=call_id,
                    tool_name=name,
                    verdict="ALLOW",
                    executed=True,
                    output=out,
                )
            )

        return GuardedTurnResult(outcomes=tuple(outcomes))
