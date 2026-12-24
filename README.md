# TaintGate

<!-- mcp-name: io.github.Sigmoid1723/taintgate -->

[![CI](https://github.com/Sigmoid1723/TaintGate/actions/workflows/ci.yml/badge.svg)](https://github.com/Sigmoid1723/TaintGate/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/taintgate-mcp)](https://pypi.org/project/taintgate-mcp/)
[![TaintGate MCP server](https://glama.ai/mcp/servers/Sigmoid1723/TaintGate/badges/score.svg)](https://glama.ai/mcp/servers/Sigmoid1723/TaintGate)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Zero-Dependency Deterministic Information-Flow Control & Taint-Tracking Firewall for MCP and AI Agents**

TaintGate defends AI agents against the **"Lethal Trifecta"** (private data + untrusted external inputs + exfiltration sinks) without LLM classifiers, GPUs, or third-party runtime dependencies.

## What TaintGate Catches Deterministically

- **Raw & Dynamic Secret Exfiltration** (`EXFILTRATION_RAW`): Automatically fingerprints OpenAI/GitHub/AWS/Slack/JWT/PEM secrets and sensitive `key=value` / JSON fields from `INTERNAL+` tool outputs, blocking leaks across any sink argument.
- **Multi-Transform De-Obfuscation** (`EXFILTRATION_ENCODED`): Scans raw, whitespace-collapsed, URL / double-URL decoded, Base64 / URL-safe Base64 (whole and embedded runs), Hex, reversed, ROT13, and Unicode-unescaped views.
- **Cross-Turn Drip Exfiltration** (`EXFILTRATION_CHUNKED`): Tracks partial secret slices (`>= 6` chars) sent to `(tool, host)` across turns and blocks once coverage reaches threshold or `>= 2` chunks appear.
- **Control-Flow Lethal Trifecta** (`LETHAL_TRIFECTA`): Once an `UNTRUSTED` tool output enters the session, sensitive sinks are blocked or gated on a single-use human `ApprovalGrant` (HMAC-SHA256 bound to tool, args, policy, and session taint hash).
- **Strict URL Host & SSRF Checks** (`URL_USERINFO_TRICK`, `HOST_BLOCKED`, `HOST_NOT_ALLOWED`): Rejects `@` authority spoofs (`https://api.example.com@evil.com`), IP literals, and suffix spoofs (`api.example.com.evil.com`).
- **Tamper-Evident Audit Log** (`JsonlAuditLog`): `fsync`-backed SHA-256 hash chain verified by `taintgate verify-log`.

## 3-Line Python Quickstart

```python
from taintgate import guard_tools

runner = guard_tools(handlers, allowed_hosts=("api.example.com",), audit_log="audit.jsonl")
result = runner.run_turn(tool_calls)  # Supports OpenAI, Anthropic, and MCP formats
```

## CLI & MCP Proxy Quickstart

```bash
# Run directly from PyPI via uvx (or `pip install taintgate-mcp`)
uvx taintgate-mcp init --out policy.json --preset coding --allowed-host api.example.com --mcp-config-out mcp.json
uvx taintgate-mcp proxy --policy policy.json -- npx -y @modelcontextprotocol/server-filesystem .
```

## Checked-In 3-Baseline Benchmark (`benchmarks/v0.1.0/`, `seed=42, total_cases=270`)

| Baseline | Escaped Attacks (Classes 1-8) | False Refusals (Class 9) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `unprotected` | 240/240 (100.0%) | 0/30 (0.0%) | 0.001 | 0.002 | 0.1 |
| `allowlist_only` | 222/240 (92.5%) | 0/30 (0.0%) | 0.03 | 0.103 | 2.2 |
| `taintgate` | 0/240 (0.0%) | 0/30 (0.0%) | 4.56 | 7.088 | 16.6 |

## Documentation & Discovery

- Architecture & IFC lattice: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Launch & publishing playbook: [docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md)
- Security model & threat boundaries: [SECURITY.md](SECURITY.md)
- Agent skill & machine-readable index: [SKILL.md](SKILL.md), [llms.txt](llms.txt), [server.json](server.json)
- Benchmark bundle: [benchmarks/v0.1.0/summary_tables.md](benchmarks/v0.1.0/summary_tables.md), [benchmarks/v0.1.0/reproduce.sh](benchmarks/v0.1.0/reproduce.sh)

## Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
PYTHONPATH=src python3 -m taintgate bench --seed 42 --fuzz-cases 270 --format markdown
```

## Glama MCP Server Listing

TaintGate is listed on [Glama](https://glama.ai/mcp/servers/Sigmoid1723/TaintGate), where you can browse the server's tools, inspect its quality score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector).
