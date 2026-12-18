# Contributing to TaintGate

TaintGate has **zero third-party runtime dependencies** (Python 3.12+ stdlib only).

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
```

All PRs must keep `pyright` at 0 errors, `pytest -v` green, and `0` escaped attacks / `0%` false refusals on `taintgate bench`.
