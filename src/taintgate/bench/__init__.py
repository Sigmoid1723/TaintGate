"""Deterministic 3-baseline taint-tracking and exfiltration benchmark."""

from taintgate.bench.export import export_paper_artifacts
from taintgate.bench.runner import format_markdown, run_benchmark

__all__ = ["export_paper_artifacts", "format_markdown", "run_benchmark"]
