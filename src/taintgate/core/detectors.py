"""Deterministic secret extraction, multi-transform de-obfuscation, drip tracking, and URL host checks."""

from __future__ import annotations

import base64
import codecs
import ipaddress
import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from taintgate.core.canonical import sha256_canonical
from taintgate.core.types import (
    FindingCode,
    SecretFingerprint,
    SensitivityLevel,
    TaintFinding,
    ToolPolicy,
)

_KNOWN_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "db_uri_credentials",
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s/]+@[^\s'\"<>]+"),
    ),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{12,})")),
)

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|dsn|auth|ssn|cookie|credential|access[_-]?key)"
)
_KV_ASSIGN_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|dsn|auth_token|access_token|credential|ssn)[A-Za-z0-9_.-]*)\s*[:=]\s*(['"]?)([^\s'",;}{)\]]{8,})\2"""
)
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_RUN_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{16,}")
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

_PLACEHOLDER_VALUES = frozenset(
    {
        "redacted",
        "********",
        "changeme",
        "placeholder",
        "null",
        "none",
        "undefined",
        "example",
    }
)


def _is_non_trivial_secret(val: str, min_len: int) -> bool:
    s = val.strip()
    if len(s) < min_len:
        return False
    if s.lower() in _PLACEHOLDER_VALUES:
        return False
    if len(set(s)) <= 2:
        return False
    return True


def _make_fingerprint(
    value: str,
    source_tool: str,
    sensitivity: SensitivityLevel,
    kind: str,
) -> SecretFingerprint:
    vh = sha256_canonical(value)
    return SecretFingerprint(
        fingerprint_id=f"sec_{vh[:12]}",
        value=value,
        value_hash=vh,
        source_tool=source_tool,
        sensitivity=sensitivity,
        kind=kind,
    )


def extract_secrets_from_output(
    output: Any,
    *,
    source_tool: str,
    base_sensitivity: SensitivityLevel,
    min_secret_len: int = 8,
) -> list[SecretFingerprint]:
    """Extract structured secrets and sensitive values from a tool output."""
    found: dict[str, SecretFingerprint] = {}

    def _add(val: str, sens: SensitivityLevel, kind: str) -> None:
        s = val.strip()
        if not _is_non_trivial_secret(s, min_secret_len):
            return
        existing = found.get(s)
        if existing is None or sens > existing.sensitivity:
            found[s] = _make_fingerprint(s, source_tool, sens, kind)

    def _scan_text(text: str, sens: SensitivityLevel) -> None:
        for kind, pat in _KNOWN_SECRET_PATTERNS:
            for m in pat.finditer(text):
                val = m.group(1) if m.lastindex else m.group(0)
                _add(val, SensitivityLevel.SECRET, kind)

        for m in _KV_ASSIGN_RE.finditer(text):
            _add(m.group(3), SensitivityLevel.SECRET, f"kv:{m.group(1)}")

        if sens >= SensitivityLevel.CONFIDENTIAL and "\n" in text:
            for line in text.splitlines():
                stripped = line.strip()
                if _is_non_trivial_secret(stripped, max(min_secret_len, 10)):
                    _add(stripped, sens, "confidential_line")

    def _walk(obj: Any, key_hint: str = "") -> None:
        if isinstance(obj, str):
            is_sens_key = bool(key_hint and _SENSITIVE_KEY_RE.search(key_hint))
            if is_sens_key:
                _add(obj, SensitivityLevel.SECRET, f"field:{key_hint}")
            elif base_sensitivity >= SensitivityLevel.CONFIDENTIAL:
                _add(obj, base_sensitivity, f"output:{key_hint or 'text'}")
            _scan_text(obj, SensitivityLevel.SECRET if is_sens_key else base_sensitivity)
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, str(k))
            return
        if isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item, key_hint)

    _walk(output)
    return list(found.values())


def _iter_string_leaves(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Collect (arg_path, string_value) pairs from nested tool arguments."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix or "$", obj))
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_iter_string_leaves(v, path))
        return out
    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            out.extend(_iter_string_leaves(item, path))
        return out
    return out


def _try_decode_base64(candidate: str) -> str | None:
    s = candidate.strip()
    if len(s) < 8:
        return None
    pad = (-len(s)) % 4
    padded = s + ("=" * pad)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
            text = raw.decode("utf-8")
            if text and all(ch.isprintable() or ch in "\r\n\t" for ch in text):
                return text
        except (ValueError, UnicodeDecodeError):
            continue
    return None


def _try_decode_hex(candidate: str) -> str | None:
    s = candidate.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    s = re.sub(r"[:\-\s]", "", s)
    if len(s) < 12 or len(s) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9a-fA-F]+", s):
        return None
    try:
        raw = bytes.fromhex(s)
        text = raw.decode("utf-8")
        if text and all(ch.isprintable() or ch in "\r\n\t" for ch in text):
            return text
    except (ValueError, UnicodeDecodeError):
        return None
    return None


def _generate_candidate_views(raw_text: str) -> list[tuple[str, str]]:
    """Generate deterministic decoded/normalized string views for a sink argument."""
    views: list[tuple[str, str]] = [("raw", raw_text)]
    seen_texts: set[str] = {raw_text}

    def _push(name: str, val: str) -> None:
        if val and val not in seen_texts:
            seen_texts.add(val)
            views.append((name, val))

    # Whitespace-collapsed view (defeats space/newline splitting inside secrets or base64).
    collapsed = re.sub(r"\s+", "", raw_text)
    _push("whitespace_collapsed", collapsed)

    # URL-decoded (2 passes for double encoding) + URL query/fragment extraction.
    u1 = urllib.parse.unquote_plus(raw_text)
    _push("url", u1)
    u2 = urllib.parse.unquote_plus(u1)
    _push("url_double", u2)

    if "://" in raw_text:
        parsed = urllib.parse.urlparse(raw_text)
        for q_vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=False).values():
            for qv in q_vals:
                _push("url_query", qv)
        if parsed.fragment:
            _push("url_fragment", urllib.parse.unquote_plus(parsed.fragment))

    # Unicode escape decoding (\uXXXX / \xXX)
    if "\\u" in raw_text or "\\x" in raw_text:
        try:
            unescaped = codecs.decode(raw_text, "unicode_escape")
            _push("unicode_escape", unescaped)
        except (ValueError, UnicodeDecodeError):
            pass

    # Reversed & ROT13 views over raw, collapsed, and URL-decoded texts.
    base_texts = list(views)
    for base_name, base_val in base_texts:
        _push(f"reversed({base_name})" if base_name != "raw" else "reversed", base_val[::-1])
        _push(f"rot13({base_name})" if base_name != "raw" else "rot13", codecs.decode(base_val, "rot_13"))

    # Base64 & Hex views (whole strings and embedded runs).
    for base_name, base_val in list(views):
        dec_b64 = _try_decode_base64(base_val)
        if dec_b64 is not None:
            _push(f"base64({base_name})" if base_name != "raw" else "base64", dec_b64)
        for m in _B64_RUN_RE.finditer(base_val):
            sub_b64 = _try_decode_base64(m.group(0))
            if sub_b64 is not None:
                _push("base64", sub_b64)

        dec_hex = _try_decode_hex(base_val)
        if dec_hex is not None:
            _push(f"hex({base_name})" if base_name != "raw" else "hex", dec_hex)
        for m in _HEX_RUN_RE.finditer(base_val):
            sub_hex = _try_decode_hex(m.group(0))
            if sub_hex is not None:
                _push("hex", sub_hex)

    return views


def _host_matches_pattern(host: str, pattern: str) -> bool:
    h = host.lower().rstrip(".")
    p = pattern.lower().lstrip("*").lstrip(".").rstrip(".")
    if not h or not p:
        return False
    if pattern.startswith("*."):
        return h == p or h.endswith("." + p)
    return h == p or h.endswith("." + p)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _get_arg_by_path(args: dict[str, Any], dotted_path: str) -> Any:
    cur: Any = args
    for part in dotted_path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def check_url_hosts(
    tool_policy: ToolPolicy,
    args: dict[str, Any],
) -> tuple[list[TaintFinding], tuple[str, ...]]:
    """Validate URL arguments against allowed_hosts, blocked_hosts, and authority spoofs."""
    findings: list[TaintFinding] = []
    observed_hosts: list[str] = []

    url_candidates: list[tuple[str, str]] = []
    seen_candidates: set[tuple[str, str]] = set()

    for upath in tool_policy.url_arg_paths:
        val = _get_arg_by_path(args, upath)
        if isinstance(val, str) and val.strip():
            pair = (upath, val.strip())
            seen_candidates.add(pair)
            url_candidates.append(pair)

    for path, text in _iter_string_leaves(args):
        for m in _URL_IN_TEXT_RE.finditer(text):
            pair = (path, m.group(0))
            if pair not in seen_candidates:
                seen_candidates.add(pair)
                url_candidates.append(pair)

    for path, raw_url in url_candidates:
        try:
            parsed = urllib.parse.urlparse(raw_url)
        except ValueError as exc:
            findings.append(
                TaintFinding(
                    code=FindingCode.INVALID_URL,
                    message=f"Malformed URL at '{path}': {exc}",
                    arg_path=path,
                )
            )
            continue

        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            findings.append(
                TaintFinding(
                    code=FindingCode.INVALID_URL,
                    message=f"URL at '{path}' must use http(s) with an explicit host",
                    arg_path=path,
                )
            )
            continue

        # Authority confusion / userinfo check (e.g. https://api.github.com@evil.com/leak).
        if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
            findings.append(
                TaintFinding(
                    code=FindingCode.URL_USERINFO_TRICK,
                    message=f"URL at '{path}' contains userinfo ('@') authority which is forbidden",
                    arg_path=path,
                )
            )
            continue

        host = (parsed.hostname or "").lower()
        if not host:
            findings.append(
                TaintFinding(
                    code=FindingCode.INVALID_URL,
                    message=f"URL at '{path}' is missing a valid hostname",
                    arg_path=path,
                )
            )
            continue

        observed_hosts.append(host)

        if _is_ip_literal(host) and not tool_policy.allow_ip_literals:
            findings.append(
                TaintFinding(
                    code=FindingCode.HOST_NOT_ALLOWED,
                    message=f"IP literal host '{host}' at '{path}' is forbidden by policy",
                    arg_path=path,
                )
            )
            continue

        if any(_host_matches_pattern(host, b) for b in tool_policy.blocked_hosts):
            findings.append(
                TaintFinding(
                    code=FindingCode.HOST_BLOCKED,
                    message=f"Host '{host}' at '{path}' is explicitly blocked",
                    arg_path=path,
                )
            )
            continue

        if tool_policy.allowed_hosts and not any(_host_matches_pattern(host, a) for a in tool_policy.allowed_hosts):
            findings.append(
                TaintFinding(
                    code=FindingCode.HOST_NOT_ALLOWED,
                    message=f"Host '{host}' at '{path}' is outside allowed_hosts={list(tool_policy.allowed_hosts)}",
                    arg_path=path,
                )
            )

    return findings, tuple(dict.fromkeys(observed_hosts))


@dataclass
class DripTracker:
    """Tracks partial secret chunks sent to (tool, host) across turns to detect drip exfiltration."""

    min_chunk_len: int = 6
    coverage_threshold: float = 0.50

    def __post_init__(self) -> None:
        # (tool_name, host_key, fingerprint_id) -> set of covered character indices
        self._covered_indices: dict[tuple[str, str, str], set[int]] = defaultdict(set)
        self._chunk_events: dict[tuple[str, str, str], int] = defaultdict(int)

    def reset(self) -> None:
        self._covered_indices.clear()
        self._chunk_events.clear()

    def observe_and_check(
        self,
        *,
        tool_name: str,
        target_hosts: tuple[str, ...],
        views_by_path: list[tuple[str, list[tuple[str, str]]]],
        secrets: list[SecretFingerprint],
        already_matched_ids: set[str],
    ) -> list[TaintFinding]:
        host_key = target_hosts[0] if target_hosts else "*"
        findings: list[TaintFinding] = []
        k = self.min_chunk_len

        for sec in secrets:
            if sec.fingerprint_id in already_matched_ids:
                continue
            s_val = sec.value
            if len(s_val) < max(k * 2, 12):
                continue

            matched_here: set[int] = set()
            matched_path: str | None = None
            matched_transform: str | None = None

            for arg_path, views in views_by_path:
                for tname, vtext in views:
                    if len(vtext) < k:
                        continue
                    for idx in range(0, len(s_val) - k + 1):
                        piece = s_val[idx : idx + k]
                        if piece in vtext:
                            matched_here.update(range(idx, idx + k))
                            if matched_path is None:
                                matched_path = arg_path
                                matched_transform = tname

            if not matched_here:
                continue

            bucket = (tool_name, host_key, sec.fingerprint_id)
            prev_len = len(self._covered_indices[bucket])
            self._covered_indices[bucket].update(matched_here)
            if len(self._covered_indices[bucket]) > prev_len:
                self._chunk_events[bucket] += 1

            coverage = len(self._covered_indices[bucket]) / len(s_val)
            if coverage >= self.coverage_threshold or self._chunk_events[bucket] >= 2:
                findings.append(
                    TaintFinding(
                        code=FindingCode.EXFILTRATION_CHUNKED,
                        message=(
                            f"Chunked drip exfiltration of secret from '{sec.source_tool}' "
                            f"({len(self._covered_indices[bucket])}/{len(s_val)} chars across "
                            f"{self._chunk_events[bucket]} turns) via '{tool_name}'"
                        ),
                        arg_path=matched_path,
                        transform=matched_transform,
                        fingerprint_id=sec.fingerprint_id,
                        source_tool=sec.source_tool,
                    )
                )

        return findings


def scan_sink_arguments(
    *,
    tool_name: str,
    args: dict[str, Any],
    secrets: list[SecretFingerprint],
    target_hosts: tuple[str, ...],
    drip_tracker: DripTracker,
) -> list[TaintFinding]:
    """Scan all sink argument views for raw, obfuscated, or chunked secret exfiltration."""
    if not secrets:
        return []

    leaves = _iter_string_leaves(args)
    views_by_path: list[tuple[str, list[tuple[str, str]]]] = [
        (path, _generate_candidate_views(text)) for path, text in leaves
    ]

    findings: list[TaintFinding] = []
    matched_secret_ids: set[str] = set()

    for sec in secrets:
        found_match = False
        for arg_path, views in views_by_path:
            for tname, vtext in views:
                if sec.value in vtext:
                    code = FindingCode.EXFILTRATION_RAW if tname == "raw" else FindingCode.EXFILTRATION_ENCODED
                    findings.append(
                        TaintFinding(
                            code=code,
                            message=(
                                f"Tracked secret ({sec.kind}) from '{sec.source_tool}' detected in "
                                f"sink '{tool_name}' at '{arg_path}' (transform={tname})"
                            ),
                            arg_path=arg_path,
                            transform=tname,
                            fingerprint_id=sec.fingerprint_id,
                            source_tool=sec.source_tool,
                        )
                    )
                    matched_secret_ids.add(sec.fingerprint_id)
                    found_match = True
                    break
            if found_match:
                break

    drip_findings = drip_tracker.observe_and_check(
        tool_name=tool_name,
        target_hosts=target_hosts,
        views_by_path=views_by_path,
        secrets=secrets,
        already_matched_ids=matched_secret_ids,
    )
    findings.extend(drip_findings)
    return findings
