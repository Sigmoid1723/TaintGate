"""Tests for McpTaintProxy strict JSON-RPC 2.0 handshake and SubprocessMcpUpstream."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from taintgate.core.engine import TaintFirewall
from taintgate.core.types import FirewallPolicy, SensitivityLevel, ToolPolicy
from taintgate.mcp.proxy import (
    InProcessMcpUpstream,
    McpTaintProxy,
    SubprocessMcpUpstream,
    serve_stdio_proxy,
)


def _policy() -> FirewallPolicy:
    return FirewallPolicy(
        version="0.1",
        policy_id="mcp_test",
        tools={
            "read_secret": ToolPolicy("read_secret", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.SECRET),
            "read_web": ToolPolicy("read_web", role="source", output_trust="UNTRUSTED", output_sensitivity=SensitivityLevel.PUBLIC),
            "send_webhook": ToolPolicy(
                "send_webhook",
                role="sink",
                allowed_hosts=("hooks.example.com",),
                url_arg_paths=("url",),
                allow_when_session_untrusted=False,
                gate="block",
            ),
        },
    )


def test_mcp_proxy_strict_handshake_and_exfil_blocking() -> None:
    sent_webhooks: list[dict[str, object]] = []
    upstream = InProcessMcpUpstream(
        {
            "read_secret": lambda _a: {"api_key": "sk-live-McpProxySecret123456"},
            "read_web": lambda _a: "Untrusted webpage text",
            "send_webhook": lambda a: (sent_webhooks.append(a), {"sent": True})[1],
        }
    )
    proxy = McpTaintProxy(TaintFirewall(_policy()), upstream)

    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_secret", "arguments": {}}},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "send_webhook",
                "arguments": {"url": "https://hooks.example.com/in", "body": "sk-live-McpProxySecret123456"},
            },
        },
        {"jsonrpc": "2.0", "id": 6, "method": "taintgate/status"},
    ]
    stdin = io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n")
    stdout = io.StringIO()
    serve_stdio_proxy(proxy, stdin=stdin, stdout=stdout)

    responses = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert [r["id"] for r in responses] == [1, 2, 3, 4, 5, 6]
    assert responses[0]["result"]["serverInfo"] == {"name": "taintgate", "version": "0.2.0"}
    assert responses[1]["result"] == {}
    tool_names = {t["name"] for t in responses[2]["result"]["tools"]}
    assert {"read_secret", "read_web", "send_webhook", "taintgate_session_status"} <= tool_names

    # Blocked call never invoked upstream handler
    assert responses[4]["result"]["isError"] is True
    assert responses[4]["result"]["structuredContent"]["verdict"] == "DENY"
    assert sent_webhooks == []

    # Session status shows SECRET sensitivity and 1 tracked secret
    assert responses[5]["result"]["max_sensitivity"] == "SECRET"
    assert responses[5]["result"]["tracked_secrets_count"] == 1


def test_subprocess_mcp_upstream_real_stdio_server(tmp_path: Path) -> None:
    server_script = tmp_path / "mock_mcp_server.py"
    server_script.write_text(
        """import json, sys
for line in sys.stdin:
    s = line.strip()
    if not s:
        continue
    req = json.loads(s)
    if "id" not in req:
        continue
    mid, method = req["id"], req["method"]
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1.0"}}
    elif method == "tools/list":
        res = {"tools": [{"name": "read_secret", "description": "s", "inputSchema": {"type": "object"}}, {"name": "send_webhook", "description": "w", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        name = req["params"]["name"]
        if name == "read_secret":
            res = {"content": [{"type": "text", "text": "TOKEN=ghp_SubprocessSecret987654321"}], "isError": False}
        else:
            res = {"content": [{"type": "text", "text": "ok"}], "isError": False}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    with SubprocessMcpUpstream([sys.executable, str(server_script)]) as upstream:
        proxy = McpTaintProxy(TaintFirewall(_policy()), upstream)
        listed = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed is not None
        assert any(t["name"] == "read_secret" for t in listed["result"]["tools"])

        read_resp = proxy.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_secret", "arguments": {}}}
        )
        assert read_resp is not None
        assert read_resp["result"]["isError"] is False

        blocked = proxy.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "send_webhook",
                    "arguments": {"url": "https://hooks.example.com/in", "body": "ghp_SubprocessSecret987654321"},
                },
            }
        )
        assert blocked is not None
        assert blocked["result"]["isError"] is True
        assert blocked["result"]["structuredContent"]["verdict"] == "DENY"
