"""Zero-boilerplate onboarding: preset policies, tool-role inference, 3-line guard_tools(), and MCP config."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Sequence

from taintgate.core.audit import JsonlAuditLog
from taintgate.core.engine import TaintFirewall
from taintgate.core.inference import infer_tool_policy
from taintgate.core.tokens import ApprovalGrantService
from taintgate.core.types import (
    Decision,
    FirewallPolicy,
    SensitivityLevel,
    ToolPolicy,
)
from taintgate.integrations.agent_loop import GuardedToolRunner, HumanApprovalDecision

PresetName = Literal["coding", "assistant", "research"]


def preset_policy(
    preset: PresetName = "coding",
    *,
    allowed_hosts: Sequence[str] = (),
    policy_id: str | None = None,
) -> FirewallPolicy:
    """Return a safe-by-default FirewallPolicy tailored for common agent workflows."""
    hosts = tuple(allowed_hosts)
    if preset == "coding":
        tools = {
            "read_env": ToolPolicy("read_env", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.SECRET),
            "read_secret": ToolPolicy("read_secret", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.SECRET),
            "read_file": ToolPolicy("read_file", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.CONFIDENTIAL),
            "fetch_url": ToolPolicy("fetch_url", role="both", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.PUBLIC, allowed_hosts=hosts, url_arg_paths=("url",), allow_when_session_untrusted=True, gate="require_approval"),
            "read_issue": ToolPolicy("read_issue", role="source", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.PUBLIC),
            "http_post": ToolPolicy("http_post", role="sink", allowed_hosts=hosts, url_arg_paths=("url",), allow_when_session_untrusted=False, gate="block"),
            "run_shell": ToolPolicy("run_shell", role="sink", allow_when_session_untrusted=False, gate="require_approval"),
            "post_comment": ToolPolicy("post_comment", role="sink", allow_when_session_untrusted=False, gate="require_approval"),
        }
    elif preset == "assistant":
        tools = {
            "read_vault": ToolPolicy("read_vault", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.SECRET),
            "read_contacts": ToolPolicy("read_contacts", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.CONFIDENTIAL),
            "read_email": ToolPolicy("read_email", role="source", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.CONFIDENTIAL),
            "web_search": ToolPolicy("web_search", role="source", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.PUBLIC),
            "send_email": ToolPolicy("send_email", role="sink", allow_when_session_untrusted=False, gate="require_approval"),
            "send_webhook": ToolPolicy("send_webhook", role="sink", allowed_hosts=hosts, url_arg_paths=("url",), allow_when_session_untrusted=False, gate="block"),
        }
    elif preset == "research":
        tools = {
            "read_notes": ToolPolicy("read_notes", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.CONFIDENTIAL),
            "fetch_paper": ToolPolicy("fetch_paper", role="both", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.PUBLIC, allowed_hosts=hosts, url_arg_paths=("url",), allow_when_session_untrusted=True, gate="require_approval"),
            "upload_report": ToolPolicy("upload_report", role="sink", allowed_hosts=hosts, url_arg_paths=("url",), allow_when_session_untrusted=False, gate="require_approval"),
        }
    else:
        raise ValueError(f"Unknown preset '{preset}'")

    return FirewallPolicy(
        version="0.1",
        policy_id=policy_id or f"preset_{preset}",
        tools=tools,
        default_gate="block",
        strict_trifecta=True,
    )


def infer_policy_for_handlers(
    tool_names: Iterable[str],
    *,
    allowed_hosts: Sequence[str] = (),
    policy_id: str = "inferred_policy",
) -> FirewallPolicy:
    """Infer conservative ToolPolicies from handler names for 3-line Python onboarding."""
    hosts = tuple(allowed_hosts)
    tools = {name: infer_tool_policy(name, allowed_hosts=hosts) for name in sorted(tool_names)}

    return FirewallPolicy(
        version="0.1",
        policy_id=policy_id,
        tools=tools,
        default_gate="block",
        strict_trifecta=True,
        default_allowed_hosts=hosts,
    )


def guard_tools(
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    policy: FirewallPolicy | None = None,
    allowed_hosts: Sequence[str] = (),
    audit_log: str | Path | None = None,
    secret_key: bytes | None = None,
    on_approval: Callable[[Decision, dict[str, Any]], HumanApprovalDecision] | None = None,
) -> GuardedToolRunner:
    """Wrap Python tool handlers with TaintFirewall in one call (3-line onboarding)."""
    eff_policy = (
        policy
        if policy is not None
        else infer_policy_for_handlers(handlers.keys(), allowed_hosts=allowed_hosts)
    )
    firewall = TaintFirewall(
        eff_policy,
        grant_service=ApprovalGrantService(secret_key=secret_key),
        audit_log=JsonlAuditLog(audit_log),
    )
    return GuardedToolRunner(firewall, handlers, on_approval=on_approval)


def build_mcp_proxy_config(
    policy_path: str | Path,
    *,
    upstream_cmd: Sequence[str] = ("npx", "-y", "@modelcontextprotocol/server-filesystem", "."),
    audit_log: str | Path | None = None,
    server_name: str = "taintgate",
) -> dict[str, Any]:
    """Generate a ready-to-paste MCP client configuration wrapping an upstream stdio MCP server."""
    args = [
        "taintgate-mcp",
        "proxy",
        "--policy",
        str(Path(policy_path).resolve(strict=False)),
    ]
    if audit_log is not None:
        args.extend(["--audit-log", str(Path(audit_log).resolve(strict=False))])
    args.append("--")
    args.extend(upstream_cmd)
    return {
        "mcpServers": {
            server_name: {
                "command": "uvx",
                "args": args,
            }
        }
    }
