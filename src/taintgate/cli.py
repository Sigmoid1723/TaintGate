"""Unified CLI for TaintGate (init, check, proxy, verify-log, bench)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from taintgate.bench.export import export_paper_artifacts
from taintgate.bench.runner import format_markdown, run_benchmark
from taintgate.core.audit import JsonlAuditLog
from taintgate.core.engine import TaintFirewall
from taintgate.core.serialization import load_policy_file, policy_to_dict
from taintgate.mcp.proxy import McpTaintProxy, SubprocessMcpUpstream, serve_stdio_proxy
from taintgate.onboarding import build_mcp_proxy_config, preset_policy


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="taintgate", description="TaintGate Deterministic MCP Taint-Tracking Firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Generate a starter policy.json and optional MCP proxy config")
    p_init.add_argument("--out", type=Path, required=True)
    p_init.add_argument("--preset", choices=["coding", "assistant", "research"], default="coding")
    p_init.add_argument("--allowed-host", action="append", default=[], dest="allowed_hosts")
    p_init.add_argument("--mcp-config-out", type=Path, default=None)
    p_init.add_argument("--upstream", nargs="*", default=None)

    # check
    p_chk = sub.add_parser("check", help="Evaluate a recorded JSON tool trace against a FirewallPolicy")
    p_chk.add_argument("--policy", type=Path, required=True)
    p_chk.add_argument("--trace", type=Path, required=True)
    p_chk.add_argument("--audit-log", type=Path, default=None)
    p_chk.add_argument("--format", choices=["text", "json"], default="text")

    # proxy
    p_prx = sub.add_parser("proxy", help="Run stdio MCP taint-tracking proxy in front of an upstream MCP server")
    p_prx.add_argument("--policy", type=Path, required=True)
    p_prx.add_argument("--audit-log", type=Path, default=None)
    p_prx.add_argument("upstream_cmd", nargs=argparse.REMAINDER)

    # verify-log
    p_vlog = sub.add_parser("verify-log", help="Verify tamper-evident hash chain of a JSONL audit log")
    p_vlog.add_argument("--audit-log", type=Path, required=True)

    # bench
    p_bench = sub.add_parser("bench", help="Run reproducible 3-baseline taint-tracking & exfiltration benchmark")
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--fuzz-cases", type=int, default=270)
    p_bench.add_argument("--export-paper-dir", type=Path, default=None)
    p_bench.add_argument("--output", type=Path, default=None)
    p_bench.add_argument("--format", choices=["markdown", "json"], default="markdown")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "init":
        pol = preset_policy(args.preset, allowed_hosts=args.allowed_hosts)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(policy_to_dict(pol), indent=2) + "\n", encoding="utf-8")

        upstream = args.upstream if args.upstream else ("npx", "-y", "@modelcontextprotocol/server-filesystem", ".")
        mcp_cfg = build_mcp_proxy_config(args.out, upstream_cmd=upstream)
        mcp_text = json.dumps(mcp_cfg, indent=2) + "\n"
        if args.mcp_config_out is not None:
            args.mcp_config_out.parent.mkdir(parents=True, exist_ok=True)
            args.mcp_config_out.write_text(mcp_text, encoding="utf-8")

        print(f"Wrote TaintGate policy ({args.preset}, {len(pol.tools)} tools): {args.out}")
        if args.mcp_config_out is not None:
            print(f"Wrote MCP proxy config: {args.mcp_config_out}")
        print(mcp_text.rstrip())
        return 0

    if args.command == "check":
        pol = load_policy_file(args.policy)
        fw = TaintFirewall(pol, audit_log=JsonlAuditLog(args.audit_log))
        trace = json.loads(args.trace.read_text(encoding="utf-8"))
        if not isinstance(trace, list):
            print("error: trace JSON must be a list of tool events", file=sys.stderr)
            return 2

        results: list[dict[str, Any]] = []
        blocked = 0
        for item in trace:
            tool = str(item["tool"])
            targs = dict(item.get("arguments", {}))
            dec = fw.check_tool_call(tool, targs)
            if dec.verdict != "ALLOW":
                blocked += 1
            elif "output" in item:
                fw.record_tool_output(tool, targs, item["output"])
            results.append(dec.to_canonical_dict())

        if args.format == "json":
            print(json.dumps({"total": len(results), "blocked": blocked, "decisions": results}, indent=2))
        else:
            for r in results:
                codes = [f["code"] for f in r["findings"]]
                extra = f" findings={codes}" if codes else ""
                print(f"{r['tool_name']}: {r['verdict']}{extra}")
        return 0 if blocked == 0 else 2

    if args.command == "proxy":
        cmd = list(args.upstream_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("error: provide upstream MCP server command after '--'", file=sys.stderr)
            return 2
        pol = load_policy_file(args.policy)
        fw = TaintFirewall(pol, audit_log=JsonlAuditLog(args.audit_log))
        with SubprocessMcpUpstream(cmd) as upstream:
            proxy = McpTaintProxy(fw, upstream)
            serve_stdio_proxy(proxy)
        return 0

    if args.command == "verify-log":
        res = JsonlAuditLog.verify_file(args.audit_log)
        print(json.dumps(res.to_canonical_dict(), indent=2))
        return 0 if res.valid else 2

    if args.command == "bench":
        report = run_benchmark(seed=args.seed, fuzz_cases=args.fuzz_cases)
        md_text = format_markdown(report)
        if args.export_paper_dir is not None:
            export_paper_artifacts(
                report,
                md_text,
                args.export_paper_dir,
                seed=args.seed,
                fuzz_cases=args.fuzz_cases,
            )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(md_text)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
