"""Zero-dependency strict MCP JSON-RPC 2.0 intercepting taint-tracking proxy."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, Callable, Protocol, Sequence, TextIO

from taintgate.core.canonical import canonical_dumps
from taintgate.core.engine import TaintFirewall
from taintgate.core.serialization import grant_from_dict
from taintgate.core.types import ApprovalGrant


class McpUpstream(Protocol):
    """Protocol for upstream MCP tool providers (in-process or stdio subprocess)."""

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None: ...

    def close(self) -> None: ...


def _to_mcp_result(raw: Any, *, is_error: bool = False) -> dict[str, Any]:
    if isinstance(raw, dict) and "content" in raw and isinstance(raw["content"], list):
        out = dict(raw)
        out.setdefault("isError", is_error)
        return out
    if isinstance(raw, str):
        return {
            "content": [{"type": "text", "text": raw}],
            "isError": is_error,
        }
    return {
        "content": [{"type": "text", "text": canonical_dumps(raw)}],
        "structuredContent": raw if isinstance(raw, dict) else {"value": raw},
        "isError": is_error,
    }


def _extract_scannable_output(mcp_result: dict[str, Any]) -> Any:
    if "structuredContent" in mcp_result:
        return mcp_result["structuredContent"]
    content = mcp_result.get("content")
    if isinstance(content, list):
        texts = [item.get("text", "") for item in content if isinstance(item, dict) and item.get("type") == "text"]
        if len(texts) == 1:
            return texts[0]
        if texts:
            return "\n".join(texts)
    return mcp_result


class InProcessMcpUpstream:
    """In-process MCP upstream backed by Python callables."""

    def __init__(
        self,
        handlers: dict[str, Callable[[dict[str, Any]], Any]],
        schemas: dict[str, dict[str, Any]] | None = None,
        descriptions: dict[str, str] | None = None,
    ) -> None:
        self._handlers = dict(handlers)
        self._schemas = dict(schemas or {})
        self._descriptions = dict(descriptions or {})

    def list_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for name in sorted(self._handlers):
            tools.append(
                {
                    "name": name,
                    "description": self._descriptions.get(name, f"Tool '{name}' guarded by TaintGate"),
                    "inputSchema": self._schemas.get(name, {"type": "object", "additionalProperties": True}),
                }
            )
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        handler = self._handlers.get(name)
        if handler is None:
            return _to_mcp_result({"error": f"Unknown tool '{name}'"}, is_error=True)
        try:
            res = handler(arguments)
        except Exception as exc:
            return _to_mcp_result({"error": str(exc)}, is_error=True)
        return _to_mcp_result(res, is_error=False)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        return None

    def close(self) -> None:
        return None


class SubprocessMcpUpstream:
    """Stdio subprocess MCP upstream proxy client."""

    def __init__(self, command: Sequence[str]) -> None:
        if not command:
            raise ValueError("Upstream command must be non-empty")
        self._command = list(command)
        self._proc: subprocess.Popen[str] | None = None
        self._next_id = 1
        self._initialized = False

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is None:
            self._proc = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        return self._proc

    def _request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        proc = self._ensure_started()
        assert proc.stdin is not None and proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        proc.stdin.write(canonical_dumps(payload) + "\n")
        proc.stdin.flush()

        for line in proc.stdout:
            stripped = line.strip()
            if not stripped:
                continue
            msg = json.loads(stripped)
            if isinstance(msg, dict) and msg.get("id") == req_id:
                return msg
        raise RuntimeError(f"Upstream MCP server closed stdout before replying to '{method}'")

    def _ensure_initialized(self) -> None:
        if self._initialized:
            return
        self._request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "taintgate-proxy", "version": "0.2.0"},
            },
        )
        self.notify("notifications/initialized")
        self._initialized = True

    def list_tools(self) -> list[dict[str, Any]]:
        self._ensure_initialized()
        resp = self._request("tools/list", {})
        result = resp.get("result", {})
        tools = result.get("tools", [])
        return list(tools) if isinstance(tools, list) else []

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self._ensure_initialized()
        resp = self._request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            return _to_mcp_result({"error": resp["error"]}, is_error=True)
        result = resp.get("result", {})
        return result if isinstance(result, dict) else _to_mcp_result(result)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        proc = self._ensure_started()
        assert proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        proc.stdin.write(canonical_dumps(msg) + "\n")
        proc.stdin.flush()

    def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.close()
                self._proc.wait(timeout=3.0)
            except Exception:
                self._proc.kill()
            finally:
                self._proc = None

    def __enter__(self) -> "SubprocessMcpUpstream":
        self._ensure_started()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class McpTaintProxy:
    """Zero-dependency MCP JSON-RPC 2.0 proxy enforcing TaintFirewall before & after tool calls."""

    def __init__(self, firewall: TaintFirewall, upstream: McpUpstream) -> None:
        self._firewall = firewall
        self._upstream = upstream

    def _jsonrpc_ok(self, req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _jsonrpc_err(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def handle_jsonrpc(self, message: dict[str, Any] | str) -> dict[str, Any] | None:
        """Handle one JSON-RPC 2.0 message; return None for notifications."""
        try:
            req = json.loads(message) if isinstance(message, str) else message
        except json.JSONDecodeError as exc:
            return self._jsonrpc_err(None, -32700, f"Parse error: {exc}")

        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return self._jsonrpc_err(req.get("id") if isinstance(req, dict) else None, -32600, "Invalid Request")

        if "id" not in req:
            method_notif = req["method"]
            if method_notif != "notifications/initialized":
                p = req.get("params")
                self._upstream.notify(method_notif, p if isinstance(p, dict) else None)
            return None

        req_id = req["id"]
        method = req["method"]
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return self._jsonrpc_err(req_id, -32602, "params must be an object")

        if method == "ping":
            return self._jsonrpc_ok(req_id, {})

        if method == "initialize":
            return self._jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "taintgate", "version": "0.2.0"},
                },
            )

        if method == "tools/list":
            tools = list(self._upstream.list_tools())
            tools.append(
                {
                    "name": "taintgate_session_status",
                    "description": "Inspect current TaintGate session sensitivity, untrusted taint, and tracked secret count",
                    "inputSchema": {"type": "object", "properties": {}},
                }
            )
            return self._jsonrpc_ok(req_id, {"tools": tools})

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._jsonrpc_err(req_id, -32602, "tools/call requires name (str) and arguments (object)")

            if tool_name == "taintgate_session_status":
                return self._jsonrpc_ok(req_id, _to_mcp_result(self._firewall.snapshot().to_canonical_dict()))

            grant: ApprovalGrant | None = None
            meta = params.get("_meta")
            if isinstance(meta, dict) and isinstance(meta.get("approval_grant"), dict):
                try:
                    grant = grant_from_dict(meta["approval_grant"])
                except (KeyError, TypeError, ValueError) as exc:
                    return self._jsonrpc_ok(req_id, _to_mcp_result({"error": f"Invalid approval_grant: {exc}"}, is_error=True))

            decision = self._firewall.check_tool_call(tool_name, arguments, grant=grant)
            if decision.verdict == "DENY":
                return self._jsonrpc_ok(
                    req_id,
                    _to_mcp_result(
                        {
                            "verdict": "DENY",
                            "blocked": True,
                            "decision": decision.to_canonical_dict(),
                        },
                        is_error=True,
                    ),
                )
            if decision.verdict == "REQUIRE_APPROVAL":
                return self._jsonrpc_ok(
                    req_id,
                    _to_mcp_result(
                        {
                            "verdict": "REQUIRE_APPROVAL",
                            "requires_human_approval": True,
                            "decision": decision.to_canonical_dict(),
                        },
                        is_error=True,
                    ),
                )

            upstream_res = self._upstream.call_tool(tool_name, arguments)
            scannable = _extract_scannable_output(upstream_res)
            self._firewall.record_tool_output(tool_name, arguments, scannable)
            return self._jsonrpc_ok(req_id, upstream_res)

        if method == "taintgate/status":
            return self._jsonrpc_ok(req_id, self._firewall.snapshot().to_canonical_dict())

        if method == "taintgate/reset":
            self._firewall.reset_session()
            return self._jsonrpc_ok(req_id, self._firewall.snapshot().to_canonical_dict())

        if method == "taintgate/check":
            tname = params.get("name")
            targs = params.get("arguments") or {}
            if not isinstance(tname, str) or not isinstance(targs, dict):
                return self._jsonrpc_err(req_id, -32602, "taintgate/check requires name (str) and arguments (object)")
            dec = self._firewall.check_tool_call(tname, targs)
            return self._jsonrpc_ok(req_id, dec.to_canonical_dict())

        return self._jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def serve_stdio_proxy(
    proxy: McpTaintProxy,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP proxy loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for line in in_stream:
        stripped = line.strip()
        if not stripped:
            continue
        resp = proxy.handle_jsonrpc(stripped)
        if resp is None:
            continue
        out_stream.write(canonical_dumps(resp) + "\n")
        out_stream.flush()
