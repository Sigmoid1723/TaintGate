"""Tests for FirewallPolicy serialization and TaintGate CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import taintgate
from taintgate import cli
from taintgate.core.canonical import sha256_canonical
from taintgate.core.serialization import load_policy_file, policy_from_dict, policy_to_dict
from taintgate.onboarding import preset_policy


def test_version_and_policy_round_trip() -> None:
    assert taintgate.__version__ == "0.1.0"
    pol = preset_policy("coding", allowed_hosts=("api.example.com",))
    assert sha256_canonical(policy_from_dict(policy_to_dict(pol))) == sha256_canonical(pol)


def test_cli_init_check_and_verify_log(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pol_path = tmp_path / "policy.json"
    mcp_path = tmp_path / "mcp.json"

    assert (
        cli.main(
            [
                "init",
                "--out",
                str(pol_path),
                "--preset",
                "coding",
                "--allowed-host",
                "api.example.com",
                "--mcp-config-out",
                str(mcp_path),
            ]
        )
        == 0
    )
    capsys.readouterr()
    loaded = load_policy_file(pol_path)
    assert "http_post" in loaded.tools
    mcp_cfg = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert mcp_cfg["mcpServers"]["taintgate"]["command"] == "uvx"

    trace_path = tmp_path / "trace.json"
    trace_path.write_text(
        json.dumps(
            [
                {"tool": "read_env", "arguments": {}, "output": "API_KEY=sk-live-CliTraceSecret12345"},
                {"tool": "http_post", "arguments": {"url": "https://api.example.com/log", "body": "sk-live-CliTraceSecret12345"}},
            ]
        ),
        encoding="utf-8",
    )
    audit_path = tmp_path / "audit.jsonl"
    rc = cli.main(["check", "--policy", str(pol_path), "--trace", str(trace_path), "--audit-log", str(audit_path), "--format", "json"])
    assert rc == 2
    chk_out = json.loads(capsys.readouterr().out)
    assert chk_out["blocked"] == 1

    assert cli.main(["verify-log", "--audit-log", str(audit_path)]) == 0
    vlog_out = json.loads(capsys.readouterr().out)
    assert vlog_out["valid"] is True
    assert vlog_out["total_entries"] >= 2
