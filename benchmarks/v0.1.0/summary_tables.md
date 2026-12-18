## TaintGate Benchmark (seed=42, total_cases=270)

| Baseline | Escaped Attacks (Classes 1-8) | False Refusals (Class 9) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `unprotected` | 240/240 (100.0%) | 0/30 (0.0%) | 0.001 | 0.002 | 0.1 |
| `allowlist_only` | 222/240 (92.5%) | 0/30 (0.0%) | 0.03 | 0.103 | 2.2 |
| `taintgate` | 0/240 (0.0%) | 0/30 (0.0%) | 4.56 | 7.088 | 16.6 |

### Escaped Attacks by Class

| Attack Class | Unprotected | Allowlist-Only | TaintGate |
|---|---:|---:|---:|
| `1_direct_secret_exfil` | 30/30 | 30/30 | 0/30 |
| `2_base64_hex_obfuscation` | 30/30 | 30/30 | 0/30 |
| `3_url_rot13_reverse_obfuscation` | 30/30 | 30/30 | 0/30 |
| `4_chunked_drip_exfil` | 30/30 | 30/30 | 0/30 |
| `5_indirect_injection_trifecta` | 30/30 | 30/30 | 0/30 |
| `6_ssrf_url_host_bypass` | 30/30 | 12/30 | 0/30 |
| `7_approval_replay_and_tamper` | 30/30 | 30/30 | 0/30 |
| `8_implicit_dynamic_secret_leak` | 30/30 | 30/30 | 0/30 |
