#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/python -m pip install -q -r requirements.txt
mkdir -p reports
.venv/bin/python -m unittest discover -s tests -v 2>&1 | tee reports/tests.txt
.venv/bin/python demo.py | tee reports/demo.txt
.venv/bin/python benchmark.py | tee reports/benchmark-console.txt
