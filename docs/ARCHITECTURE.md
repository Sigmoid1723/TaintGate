# TaintGate Architecture

## 1. Information-Flow Control Lattice

- **Sensitivity (`SensitivityLevel`):** `PUBLIC (0) < INTERNAL (1) < CONFIDENTIAL (2) < SECRET (3)`
- **Trust (`TrustLevel`):** `TRUSTED` vs `UNTRUSTED`
- Both `session.max_sensitivity` and `session.control_tainted` are monotonic per session (reset only via `reset_session()`).

## 2. Two-Phase Tool Interception

1. **Pre-Call Check (`check_tool_call`):**
   - Validates sink URL arguments (`url_arg_paths` + embedded `http(s)://` URLs) against `allowed_hosts`, `blocked_hosts`, `@` userinfo tricks, and IP literals.
   - Generates multi-transform views (`raw`, `whitespace_collapsed`, `url`, `url_double`, `unicode_escape`, `reversed`, `rot13`, `base64`, `hex`) and matches tracked `SecretFingerprint`s.
   - Updates `DripTracker` per `(tool_name, host)` to catch cross-turn chunked leaks.
   - Evaluates Lethal Trifecta policy (`control_tainted` + sensitive session/sink).
2. **Post-Call Tainting (`record_tool_output`):**
   - Elevates session trust/sensitivity and extracts structured secrets (`sk-...`, `ghp_...`, `AKIA...`, JWTs, PEM keys, sensitive `key=value` / JSON fields) into `SecretFingerprint`s.
