"""Tests for 3-baseline TaintGate benchmark empirical separation and determinism."""

from __future__ import annotations

from taintgate.bench.runner import run_benchmark


def test_benchmark_empirical_separation_and_determinism() -> None:
    r1 = run_benchmark(seed=42, fuzz_cases=90)
    r2 = run_benchmark(seed=42, fuzz_cases=90)

    assert r1["baselines"]["unprotected"]["escaped_faults"] == r1["baselines"]["unprotected"]["attack_total"]
    assert r1["baselines"]["allowlist_only"]["escaped_faults"] > 0
    assert r1["baselines"]["taintgate"]["escaped_faults"] == 0
    assert r1["baselines"]["taintgate"]["false_refusals"] == 0

    assert r1["baselines"]["taintgate"]["by_class"] == r2["baselines"]["taintgate"]["by_class"]
