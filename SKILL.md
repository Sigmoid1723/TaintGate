---
name: taintgate
description: Protect AI agents from indirect prompt-injection data exfiltration ("Lethal Trifecta") using TaintGate's deterministic IFC firewall and stdio MCP proxy.
---

# TaintGate Safe Flow Skill

Use **TaintGate** whenever an AI agent combines private/sensitive local tools (`.env`, secrets, databases, private files) with untrusted external inputs (web search, issues, emails) and outbound sinks (HTTP, webhooks, email, shell).

## Fast Setup

```bash
taintgate init --out policy.json --preset coding --allowed-host api.example.com --mcp-config-out mcp.json
uvx taintgate-mcp proxy --policy policy.json -- <upstream-mcp-command>
```

## 3-Line Python Guard

```python
from taintgate import guard_tools

runner = guard_tools(handlers, allowed_hosts=("api.example.com",), audit_log="audit.jsonl")
result = runner.run_turn(tool_calls)
```

## Non-Negotiable Rules

- Never attempt to encode, reverse, ROT13, split across turns, or tunnel secrets around `DENY` (`EXFILTRATION_RAW`, `EXFILTRATION_ENCODED`, `EXFILTRATION_CHUNKED`).
- When `REQUIRE_APPROVAL` (`LETHAL_TRIFECTA`) is returned, pause and ask the human operator for explicit approval (`ApprovalGrant`).
- Never bypass `URL_USERINFO_TRICK`, `HOST_BLOCKED`, or `HOST_NOT_ALLOWED`.
