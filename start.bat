@echo off
REM CyberLens — install, analyse (first run only) and serve on http://127.0.0.1:8000
cd /d "%~dp0"
if exist wheels (
  python -m pip install --no-index --find-links wheels -r requirements.txt
) else (
  python -m pip install -r requirements.txt
)
set PYTHONPATH=src
set PYTHONWARNINGS=ignore
if not exist data\warehouse\review_queues.parquet if exist data\submissions (
  echo First run: analysing submissions, about 3-6 minutes...
  python -m cyberlens.run
)
echo Open http://127.0.0.1:8000
python -m cyberlens.api --host 127.0.0.1 --port 8000
