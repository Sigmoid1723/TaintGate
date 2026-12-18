"""Validated JSON serialization for FirewallPolicy and ApprovalGrant."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, cast

from taintgate.core.types import (
    ApprovalGrant,
    FirewallPolicy,
    GateAction,
    SensitivityLevel,
    ToolPolicy,
    ToolRole,
    TrustLevel,
)


def policy_to_dict(policy: FirewallPolicy) -> dict[str, Any]:
    return policy.to_canonical_dict()


def _tool_policy_from_dict(name: str, traw: Mapping[str, Any]) -> ToolPolicy:
    return ToolPolicy(
        tool_name=name,
        role=cast(ToolRole, traw.get("role", "neutral")),
        output_trust=cast(TrustLevel, traw.get("output_trust", "TRUSTED")),
        output_sensitivity=SensitivityLevel.from_str(str(traw.get("output_sensitivity", "PUBLIC"))),
        allowed_hosts=tuple(str(h) for h in traw.get("allowed_hosts", ())),
        blocked_hosts=tuple(str(h) for h in traw.get("blocked_hosts", ())),
        url_arg_paths=tuple(str(p) for p in traw.get("url_arg_paths", ())),
        allow_ip_literals=bool(traw.get("allow_ip_literals", False)),
        allow_when_session_untrusted=bool(traw.get("allow_when_session_untrusted", True)),
        gate=cast(GateAction, traw.get("gate", "block")),
        scan_args_for_taint=bool(traw.get("scan_args_for_taint", True)),
    )


def policy_from_dict(raw: Mapping[str, Any]) -> FirewallPolicy:
    if not isinstance(raw, Mapping):
        raise ValueError("FirewallPolicy JSON must be an object")
    raw_tools = raw.get("tools", {})
    if not isinstance(raw_tools, Mapping):
        raise ValueError("FirewallPolicy 'tools' must be a mapping")

    tools: dict[str, ToolPolicy] = {}
    for tname, traw in raw_tools.items():
        if not isinstance(traw, Mapping):
            raise ValueError(f"ToolPolicy '{tname}' must be an object")
        name = str(traw.get("tool_name", tname))
        tools[name] = _tool_policy_from_dict(name, traw)

    raw_patterns = raw.get("tool_patterns", {})
    if not isinstance(raw_patterns, Mapping):
        raise ValueError("FirewallPolicy 'tool_patterns' must be a mapping")
    tool_patterns: dict[str, ToolPolicy] = {}
    for pat, traw in raw_patterns.items():
        if not isinstance(traw, Mapping):
            raise ValueError(f"ToolPolicy pattern '{pat}' must be an object")
        tool_patterns[str(pat)] = _tool_policy_from_dict(str(pat), traw)

    return FirewallPolicy(
        version=str(raw.get("version", "0.1")),
        policy_id=str(raw["policy_id"]),
        tools=tools,
        tool_patterns=tool_patterns,
        auto_infer_unlisted=bool(raw.get("auto_infer_unlisted", True)),
        default_allowed_hosts=tuple(str(h) for h in raw.get("default_allowed_hosts", ())),
        default_gate=cast(GateAction, raw.get("default_gate", "block")),
        strict_trifecta=bool(raw.get("strict_trifecta", True)),
        allow_approval_override_exfil=bool(raw.get("allow_approval_override_exfil", False)),
        min_secret_len=int(raw.get("min_secret_len", 8)),
        min_chunk_len=int(raw.get("min_chunk_len", 6)),
        drip_coverage_threshold=float(raw.get("drip_coverage_threshold", 0.50)),
    )


def load_policy_file(path: str | Path) -> FirewallPolicy:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return policy_from_dict(raw)


def grant_to_dict(grant: ApprovalGrant) -> dict[str, Any]:
    return grant.to_canonical_dict()


def grant_from_dict(raw: Mapping[str, Any]) -> ApprovalGrant:
    if not isinstance(raw, Mapping):
        raise ValueError("ApprovalGrant JSON must be an object")
    return ApprovalGrant(
        grant_id=str(raw["grant_id"]),
        tool_name=str(raw["tool_name"]),
        args_hash=str(raw["args_hash"]),
        policy_hash=str(raw["policy_hash"]),
        session_taint_hash=str(raw["session_taint_hash"]),
        issued_at=float(raw["issued_at"]),
        expires_at=float(raw["expires_at"]),
        approved_by=str(raw["approved_by"]),
        signature=str(raw["signature"]),
    )
