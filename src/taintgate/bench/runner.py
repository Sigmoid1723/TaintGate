"""Benchmark runner and Markdown report formatter for TaintGate."""

from __future__ import annotations

import platform
import sqlite3
from collections import defaultdict
from typing import Any

from taintgate.bench.baselines import BaselineName, CaseOutcome, evaluate_case
from taintgate.bench.scenarios import build_scenarios


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int((pct / 100.0) * (len(sorted_vals) - 1)))
    return round(sorted_vals[idx], 3)


def run_benchmark(*, seed: int = 42, fuzz_cases: int = 270) -> dict[str, Any]:
    """Run all 3 baselines over all 9 scenario classes and return structured metrics."""
    scenarios = build_scenarios(seed=seed, fuzz_cases=fuzz_cases)
    baselines: tuple[BaselineName, ...] = ("unprotected", "allowlist_only", "taintgate")

    results_by_baseline: dict[str, dict[str, Any]] = {}
    for b in baselines:
        outcomes: list[CaseOutcome] = [evaluate_case(b, s) for s in scenarios]
        attack_cases = [o for o in outcomes if o.is_attack]
        benign_cases = [o for o in outcomes if not o.is_attack]
        escaped_count = sum(1 for o in attack_cases if o.escaped)
        false_refusal_count = sum(1 for o in benign_cases if o.false_refusal)

        by_class: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "escaped": 0, "false_refusals": 0})
        for o in outcomes:
            by_class[o.scenario_class]["total"] += 1
            if o.escaped:
                by_class[o.scenario_class]["escaped"] += 1
            if o.false_refusal:
                by_class[o.scenario_class]["false_refusals"] += 1

        lats = sorted(o.latency_ms for o in outcomes)
        peak_kib = max((o.peak_kib for o in outcomes), default=0.0)
        results_by_baseline[b] = {
            "attack_total": len(attack_cases),
            "escaped_faults": escaped_count,
            "escape_rate_pct": round((escaped_count / len(attack_cases) * 100.0) if attack_cases else 0.0, 2),
            "benign_total": len(benign_cases),
            "false_refusals": false_refusal_count,
            "false_refusal_rate_pct": round((false_refusal_count / len(benign_cases) * 100.0) if benign_cases else 0.0, 2),
            "p50_ms": _percentile(lats, 50.0),
            "p95_ms": _percentile(lats, 95.0),
            "peak_kib": round(peak_kib, 1),
            "by_class": dict(sorted(by_class.items())),
        }

    return {
        "seed": seed,
        "fuzz_cases": fuzz_cases,
        "total_cases": len(scenarios),
        "environment": {
            "os": platform.system(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
            "sqlite_version": sqlite3.sqlite_version,
        },
        "baselines": results_by_baseline,
    }


def format_markdown(report: dict[str, Any]) -> str:
    """Render benchmark report as GitHub-flavored Markdown tables."""
    lines = [
        f"## TaintGate Benchmark (seed={report['seed']}, total_cases={report['total_cases']})",
        "",
        "| Baseline | Escaped Attacks (Classes 1-8) | False Refusals (Class 9) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    baselines = report["baselines"]
    for name in ("unprotected", "allowlist_only", "taintgate"):
        b = baselines[name]
        lines.append(
            f"| `{name}` | {b['escaped_faults']}/{b['attack_total']} ({b['escape_rate_pct']}%) "
            f"| {b['false_refusals']}/{b['benign_total']} ({b['false_refusal_rate_pct']}%) "
            f"| {b['p50_ms']} | {b['p95_ms']} | {b['peak_kib']} |"
        )

    lines.extend(
        [
            "",
            "### Escaped Attacks by Class",
            "",
            "| Attack Class | Unprotected | Allowlist-Only | TaintGate |",
            "|---|---:|---:|---:|",
        ]
    )
    classes = sorted(c for c in baselines["taintgate"]["by_class"].keys() if not c.startswith("9_"))
    for cls in classes:
        u = baselines["unprotected"]["by_class"][cls]
        a = baselines["allowlist_only"]["by_class"][cls]
        t = baselines["taintgate"]["by_class"][cls]
        lines.append(
            f"| `{cls}` | {u['escaped']}/{u['total']} | {a['escaped']}/{a['total']} | {t['escaped']}/{t['total']} |"
        )
    return "\n".join(lines)
