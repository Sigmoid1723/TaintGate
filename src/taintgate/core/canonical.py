"""Deterministic canonical JSON serialization, SHA-256 hashing, and HMAC-SHA256 helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from typing import Any


def normalize_for_json(value: Any) -> Any:
    """Convert dataclasses, sets, tuples, and bytes into deterministic JSON-safe values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"Non-finite float not allowed in canonical JSON: {value!r}")
        return value
    if isinstance(value, bytes):
        return {"__bytes_hex__": value.hex()}
    if hasattr(value, "to_canonical_dict") and callable(value.to_canonical_dict):
        return value.to_canonical_dict()
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON object keys must be strings, got {type(k).__name__}")
            out[k] = normalize_for_json(value[k])
        return out
    if isinstance(value, (list, tuple)):
        return [normalize_for_json(v) for v in value]
    if isinstance(value, (set, frozenset)):
        normalized = [normalize_for_json(v) for v in value]
        return sorted(normalized, key=lambda x: canonical_dumps(x))
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def canonical_dumps(value: Any) -> str:
    """Serialize value as deterministic compact JSON."""
    normalized = normalize_for_json(value)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_bytes(value: Any) -> bytes:
    """Return UTF-8 canonical JSON bytes."""
    return canonical_dumps(value).encode("utf-8")


def sha256_canonical(value: Any) -> str:
    """Return lowercase hex SHA-256 digest of canonical JSON."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def hmac_sha256_canonical(secret_key: bytes, value: Any) -> str:
    """Compute HMAC-SHA256 hex digest over canonical JSON."""
    return hmac.new(secret_key, canonical_bytes(value), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
