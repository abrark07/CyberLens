#!/usr/bin/env bash
# CyberLens — install, analyse (first run only) and serve on http://127.0.0.1:8000
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
if [ -d wheels ]; then $PY -m pip install --no-index --find-links wheels -r requirements.txt   # air-gapped install
else $PY -m pip install -r requirements.txt; fi
export PYTHONPATH=src PYTHONWARNINGS=ignore
if [ ! -f data/warehouse/review_queues.parquet ] && [ -d data/submissions ]; then
  echo "First run: analysing submissions (about 3–6 minutes)…"; $PY -m cyberlens.run
fi
echo "Open http://127.0.0.1:8000"
exec $PY -m cyberlens.api --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
