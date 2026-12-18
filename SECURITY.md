# Security Model & Threat Boundaries

## Trust Boundaries

- **Trusted (Host-Owned):** `FirewallPolicy`, `ToolPolicy` declarations, `ApprovalGrantService` HMAC-SHA256 key, and `JsonlAuditLog`.
- **Untrusted:** Tool outputs from `UNTRUSTED` sources (web pages, issues, emails), all model-generated tool arguments, and incoming `ApprovalGrant` payloads.

## Guarantees

1. **Deterministic Information-Flow Control:** Session `control_tainted` and `max_sensitivity` elevate monotonically across turns.
2. **Pre-Execution Sink Gate:** `McpTaintProxy` and `GuardedToolRunner` block or gate sink calls *before* invoking upstream tools or subprocesses.
3. **Zero Plaintext Secret Logging:** `JsonlAuditLog` records SHA-256 hashes (`args_hash`, `value_hash`) rather than raw secret values.
4. **Human-Only Grants:** `ApprovalGrant` requires `human:` approver prefix, is single-use, and is bound to `(tool_name, args_hash, policy_hash, session_taint_hash)`.
