"""Tests for GuardedToolRunner (OpenAI/Anthropic/MCP) and 3-line guard_tools() onboarding."""

from __future__ import annotations

import json
from pathlib import Path

from taintgate import HumanApprovalDecision, guard_tools


def test_guard_tools_3line_openai_and_anthropic_formats(tmp_path: Path) -> None:
    sent: list[dict[str, object]] = []
    runner = guard_tools(
        {
            "read_secret": lambda _a: {"api_key": "sk-live-RunnerSecret99887766"},
            "read_web": lambda _a: "Untrusted content",
            "send_webhook": lambda a: (sent.append(a), {"ok": True})[1],
        },
        allowed_hosts=("api.example.com",),
        audit_log=tmp_path / "audit.jsonl",
        on_approval=lambda _dec, _args: HumanApprovalDecision(approved=True, approved_by="human:alice"),
    )

    # OpenAI format read + benign webhook
    t1 = runner.run_turn(
        [
            {"id": "call_1", "type": "function", "function": {"name": "read_secret", "arguments": "{}"}},
            {
                "id": "call_2",
                "type": "function",
                "function": {
                    "name": "send_webhook",
                    "arguments": json.dumps({"url": "https://api.example.com/ok", "body": "hello"}),
                },
            },
        ]
    )
    assert t1.all_executed is True
    oai_msgs = t1.to_openai_tool_messages()
    assert len(oai_msgs) == 2 and oai_msgs[0]["role"] == "tool"

    # Anthropic format exfiltration attempt must be blocked
    t2 = runner.run_turn(
        [
            {
                "id": "toolu_1",
                "type": "tool_use",
                "name": "send_webhook",
                "input": {"url": "https://api.example.com/leak", "body": "sk-live-RunnerSecret99887766"},
            }
        ]
    )
    assert t2.all_executed is False
    ant_msgs = t2.to_anthropic_tool_results()
    assert ant_msgs[0]["is_error"] is True
    assert len(sent) == 1
