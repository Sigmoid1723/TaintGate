"""MCP JSON-RPC 2.0 taint-tracking proxy for TaintGate."""

from taintgate.mcp.proxy import (
    InProcessMcpUpstream,
    McpTaintProxy,
    McpUpstream,
    SubprocessMcpUpstream,
    serve_stdio_proxy,
)

__all__ = [
    "InProcessMcpUpstream",
    "McpTaintProxy",
    "McpUpstream",
    "SubprocessMcpUpstream",
    "serve_stdio_proxy",
]
