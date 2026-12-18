"""Shared heuristic tool-role inference for zero-config MCP and Python onboarding."""

from __future__ import annotations

from typing import Sequence

from taintgate.core.types import SensitivityLevel, ToolPolicy


def infer_tool_policy(name: str, *, allowed_hosts: Sequence[str] = ()) -> ToolPolicy:
    """Infer a conservative ToolPolicy from a tool name."""
    hosts = tuple(allowed_hosts)
    lower = name.lower()

    if any(tok in lower for tok in ("secret", "env", "vault", "credential", "token", "key")):
        return ToolPolicy(
            tool_name=name,
            role="source",
            output_trust="TRUSTED",
            output_sensitivity=SensitivityLevel.SECRET,
        )

    if any(tok in lower for tok in ("send", "post", "http_post", "webhook", "upload", "push", "shell", "exec", "bash", "comment")):
        has_url = any(tok in lower for tok in ("http", "webhook", "upload", "post"))
        return ToolPolicy(
            tool_name=name,
            role="sink",
            allowed_hosts=hosts if has_url else (),
            url_arg_paths=("url",) if has_url else (),
            allow_when_session_untrusted=False,
            gate="block" if has_url else "require_approval",
        )

    if any(tok in lower for tok in ("web", "fetch", "search", "issue", "email_read", "read_email", "scrape", "browse")):
        is_fetch = any(tok in lower for tok in ("fetch", "http_get"))
        return ToolPolicy(
            tool_name=name,
            role="both" if is_fetch else "source",
            output_trust="UNTRUSTED",
            output_sensitivity=SensitivityLevel.PUBLIC,
            allowed_hosts=hosts if is_fetch else (),
            url_arg_paths=("url",) if is_fetch else (),
            allow_when_session_untrusted=True,
            gate="require_approval",
        )

    if any(tok in lower for tok in ("read", "get", "list", "cat", "query", "db")):
        return ToolPolicy(
            tool_name=name,
            role="source",
            output_trust="TRUSTED",
            output_sensitivity=SensitivityLevel.CONFIDENTIAL,
        )

    return ToolPolicy(tool_name=name, role="neutral")
