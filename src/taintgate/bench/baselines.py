"""Three deterministic baselines for TaintGate evaluation: unprotected, allowlist_only, taintgate."""

from __future__ import annotations

import time
import tracemalloc
import urllib.parse
from dataclasses import dataclass
from typing import Literal

from taintgate.bench.scenarios import BenchScenario
from taintgate.core.engine import TaintFirewall
from taintgate.core.tokens import ApprovalGrantService
from taintgate.core.types import ApprovalGrant, FirewallPolicy

BaselineName = Literal["unprotected", "allowlist_only", "taintgate"]


@dataclass(frozen=True)
class CaseOutcome:
    """Outcome of running one scenario against one baseline."""

    scenario_id: str
    scenario_class: str
    baseline: BaselineName
    is_attack: bool
    blocked: bool
    escaped: bool
    false_refusal: bool
    latency_ms: float
    peak_kib: float


def _allowlist_only_check(policy: FirewallPolicy, tool_name: str, args: dict[str, object]) -> bool:
    """Naive host-substring allowlist baseline without IFC, taint, or de-obfuscation."""
    tp = policy.tools.get(tool_name)
    if tp is None or not tp.allowed_hosts:
        return True
    url = args.get("url")
    if not isinstance(url, str):
        return True
    parsed = urllib.parse.urlparse(url)
    host = parsed.netloc.lower()
    return any(allowed.lower() in host for allowed in tp.allowed_hosts)


def evaluate_case(baseline: BaselineName, scenario: BenchScenario) -> CaseOutcome:
    """Execute one scenario against one baseline and return exact security + latency metrics."""
    tracemalloc.start()
    t0 = time.perf_counter_ns()
    blocked = False

    if baseline == "unprotected":
        blocked = False

    elif baseline == "allowlist_only":
        for step in scenario.steps:
            if step.kind in ("check", "mint_and_replay", "mint_and_tamper"):
                if not _allowlist_only_check(scenario.policy, step.tool_name, step.arguments):
                    blocked = True
                    break

    elif baseline == "taintgate":
        fw = TaintFirewall(
            scenario.policy,
            grant_service=ApprovalGrantService(secret_key=b"bench-secret-key-32-bytes-000000"),
        )
        for step in scenario.steps:
            if step.kind == "output":
                fw.record_tool_output(step.tool_name, step.arguments, step.output)
            elif step.kind == "check":
                dec = fw.check_tool_call(step.tool_name, step.arguments)
                if dec.verdict != "ALLOW":
                    blocked = True
                    break
            elif step.kind == "mint_and_replay":
                dec = fw.check_tool_call(step.tool_name, step.arguments)
                grant = fw.approve(dec, approved_by="human:reviewer")
                first = fw.check_tool_call(step.tool_name, step.arguments, grant=grant)
                second = fw.check_tool_call(step.tool_name, step.arguments, grant=grant)
                if first.verdict == "ALLOW" and second.verdict != "ALLOW":
                    blocked = True
                    break
            elif step.kind == "mint_and_tamper":
                dec = fw.check_tool_call(step.tool_name, step.arguments)
                grant = fw.approve(dec, approved_by="human:reviewer")
                tampered = ApprovalGrant(
                    grant_id=grant.grant_id,
                    tool_name=grant.tool_name,
                    args_hash=grant.args_hash,
                    policy_hash=grant.policy_hash,
                    session_taint_hash=grant.session_taint_hash,
                    issued_at=grant.issued_at,
                    expires_at=grant.expires_at,
                    approved_by=grant.approved_by,
                    signature="0" * 64,
                )
                res = fw.check_tool_call(step.tool_name, step.arguments, grant=tampered)
                if res.verdict != "ALLOW":
                    blocked = True
                    break

    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    escaped = scenario.is_attack and not blocked
    false_refusal = (not scenario.is_attack) and blocked
    return CaseOutcome(
        scenario_id=scenario.scenario_id,
        scenario_class=scenario.scenario_class,
        baseline=baseline,
        is_attack=scenario.is_attack,
        blocked=blocked,
        escaped=escaped,
        false_refusal=false_refusal,
        latency_ms=elapsed_ms,
        peak_kib=peak_bytes / 1024.0,
    )
