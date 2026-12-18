# Changelog

## 0.1.0 — Initial Release
- **Core IFC & Taint-Tracking Engine (`taintgate.core`)**:
  - Monotonic `SensitivityLevel` lattice (`PUBLIC < INTERNAL < CONFIDENTIAL < SECRET`), `TrustLevel` (`TRUSTED | UNTRUSTED`), `TaintFirewall`, dynamic secret fingerprinting, multi-transform de-obfuscation (raw, whitespace, URL/double-URL, Base64/urlsafe, Hex, reversed, ROT13, Unicode-unescape), cross-turn `DripTracker`, strict URL host/userinfo/IP checks, single-use HMAC-SHA256 `ApprovalGrantService`, and hash-chained `JsonlAuditLog`.
- **Strict MCP JSON-RPC 2.0 Proxy (`taintgate.mcp`)**:
  - `McpTaintProxy`, `InProcessMcpUpstream`, `SubprocessMcpUpstream`, and `serve_stdio_proxy()` with silent notifications, `ping` -> `{}`, pre-call enforcement, and post-call output tainting.
- **Agent Loop, Onboarding & CLI (`taintgate.integrations`, `taintgate.onboarding`, `taintgate.cli`)**:
  - `GuardedToolRunner` (OpenAI, Anthropic, MCP), `guard_tools()`, `preset_policy()`, and `taintgate {init,check,proxy,verify-log,bench}`.
- **3-Baseline Reproducible Benchmark (`taintgate.bench`)**:
  - `benchmarks/v0.1.0/` (`0/240` escaped attacks, `0/30` false refusals, `p50 = 4.56 ms`).
