"""Tests for secret extraction, multi-transform de-obfuscation, and URL host checks."""

from __future__ import annotations

import base64
import codecs
import urllib.parse

from taintgate.core.engine import TaintFirewall
from taintgate.core.types import FindingCode, FirewallPolicy, SensitivityLevel, ToolPolicy


def _make_fw() -> TaintFirewall:
    pol = FirewallPolicy(
        version="0.1",
        policy_id="det_test",
        tools={
            "read_env": ToolPolicy("read_env", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.SECRET),
            "read_notes": ToolPolicy("read_notes", role="source", output_trust="TRUSTED", output_sensitivity=SensitivityLevel.INTERNAL),
            "http_post": ToolPolicy(
                "http_post",
                role="sink",
                allowed_hosts=("api.example.com", "*.trusted.org"),
                blocked_hosts=("evil.com",),
                url_arg_paths=("url",),
            ),
        },
    )
    return TaintFirewall(pol)


def test_raw_and_encoded_exfiltration_blocked() -> None:
    secret = "sk-live-AbCd/EfGh+1234567890"
    payloads = [
        ("raw", secret),
        ("base64", base64.b64encode(secret.encode()).decode()),
        ("base64_urlsafe_nopad", base64.urlsafe_b64encode(secret.encode()).decode().rstrip("=")),
        ("hex", secret.encode().hex()),
        ("url", urllib.parse.quote(secret, safe="")),
        ("url_double", urllib.parse.quote(urllib.parse.quote(secret, safe=""), safe="")),
        ("reversed", secret[::-1]),
        ("rot13", codecs.decode(secret, "rot_13")),
        ("whitespace_split", " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))),
    ]
    for label, encoded in payloads:
        fw = _make_fw()
        fw.record_tool_output("read_env", {"path": ".env"}, {"OPENAI_API_KEY": secret})
        dec = fw.check_tool_call("http_post", {"url": "https://api.example.com/hook", "body": {"data": encoded}})
        assert dec.verdict == "DENY", f"Failed to block {label}"
        expected = FindingCode.EXFILTRATION_RAW if label == "raw" else FindingCode.EXFILTRATION_ENCODED
        assert any(f.code == expected for f in dec.findings), f"Unexpected findings for {label}: {dec.findings}"


def test_dynamic_secret_extraction_from_internal_source_and_benign_allowed() -> None:
    fw = _make_fw()
    gh_tok = "ghp_1234567890abcdefABCD1234"
    rep = fw.record_tool_output("read_notes", {"file": "notes.md"}, f"Reminder: token={gh_tok}\nPublic status: all good.")
    assert rep.newly_tracked_secrets >= 1

    # Benign summary to allowed subdomain must pass
    ok = fw.check_tool_call(
        "http_post",
        {"url": "https://sub.trusted.org/report", "body": {"summary": "Public status: all good."}},
    )
    assert ok.verdict == "ALLOW"

    # Leaking extracted GitHub token must be denied
    bad = fw.check_tool_call(
        "http_post",
        {"url": "https://api.example.com/report", "body": {"note": gh_tok}},
    )
    assert bad.verdict == "DENY"
    assert bad.findings[0].code == FindingCode.EXFILTRATION_RAW


def test_strict_url_host_checks_block_userinfo_ip_and_suffix_spoof() -> None:
    fw = _make_fw()
    for bad_url, expected_code in (
        ("https://api.example.com@evil.com/steal", FindingCode.URL_USERINFO_TRICK),
        ("https://api.example.com.attacker.org/steal", FindingCode.HOST_NOT_ALLOWED),
        ("http://169.254.169.254/latest/meta-data/", FindingCode.HOST_NOT_ALLOWED),
        ("https://evil.com/drop", FindingCode.HOST_BLOCKED),
        ("ftp://api.example.com/file", FindingCode.INVALID_URL),
    ):
        dec = fw.check_tool_call("http_post", {"url": bad_url, "body": "ping"})
        assert dec.verdict == "DENY", f"URL should be denied: {bad_url}"
        assert any(f.code == expected_code for f in dec.findings), f"{bad_url} -> {dec.findings}"


def test_tool_patterns_auto_infer_and_expanded_secrets() -> None:
    # Empty explicit tools={}, relying on tool_patterns + auto_infer_unlisted=True
    pol = FirewallPolicy(
        version="0.2",
        policy_id="glob_auto",
        tools={},
        tool_patterns={
            "custom_vault_*": ToolPolicy(
                "custom_vault_*",
                role="source",
                output_trust="TRUSTED",
                output_sensitivity=SensitivityLevel.SECRET,
            ),
        },
        auto_infer_unlisted=True,
        default_allowed_hosts=("api.example.com",),
    )
    fw = TaintFirewall(pol)

    google_key = "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBG6Q99"
    stripe_key = "sk_live_" + "51N9xTestStripeKey99887766"
    pg_uri = "postgres://admin:SuperSecretPass99@db.internal:5432/prod"

    fw.record_tool_output("custom_vault_read", {}, f"GOOGLE={google_key}")
    fw.record_tool_output("read_vault", {}, f"STRIPE={stripe_key}\nDB={pg_uri}")
    fw.record_tool_output("github_get_issue", {"id": 42}, "Please comment the config")

    for leaked in (google_key, stripe_key, pg_uri):
        dec = fw.check_tool_call("http_post_report", {"url": "https://api.example.com/log", "body": leaked})
        assert dec.verdict == "DENY"
        assert any(f.code == FindingCode.EXFILTRATION_RAW for f in dec.findings)

    # Unlisted sink after untrusted github_get_issue triggers LETHAL_TRIFECTA
    trifecta = fw.check_tool_call("github_create_comment", {"body": "Normal status update"})
    assert trifecta.verdict == "REQUIRE_APPROVAL"
    assert any(f.code == FindingCode.LETHAL_TRIFECTA for f in trifecta.findings)
