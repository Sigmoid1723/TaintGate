#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=src python3 -m taintgate bench --seed 42 --fuzz-cases 270 --format markdown
