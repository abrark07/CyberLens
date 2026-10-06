"""Run the CyberLens analytics pipeline end to end (or selected stages).

  python -m cyberlens.run                    # all stages
  python -m cyberlens.run --from signals     # resume from a stage
  python -m cyberlens.run --only ingest --budget 150   # time-boxed incremental ingest (small machines)

Stages: ingest -> lifecycle -> features -> signals -> triangulate -> prioritise -> sampling -> (robustness) -> validate
(validate needs the evaluation-corpus ground truth; skip it on real submissions with --to prioritise).
"""
from __future__ import annotations
import argparse, sys, time
from .pipeline import ingest, lifecycle, signals, triangulate, prioritise, sampling, robustness, validate, common

STAGES = ["ingest", "lifecycle", "features", "signals", "triangulate", "prioritise", "sampling", "robustness", "validate"]
OPTIONAL = {"robustness"}          # slow (re-runs the analysis at several thresholds): only with --only robustness


def run_stage(name, budget):
    if name == "ingest": ingest.main(["--budget", str(budget)])
    elif name == "lifecycle": lifecycle.main(["--budget", str(budget)])
    elif name == "features": signals.main(["--stage", "features"])
    elif name == "signals": signals.main(["--stage", "signals", "--budget", str(budget)])
    elif name == "triangulate": triangulate.main([])
    elif name == "prioritise": prioritise.main([])
    elif name == "sampling": sampling.main([])
    elif name == "robustness": robustness.main([])
    elif name == "validate":
        if (common.ROOT / "data/ground_truth/injections.csv").exists(): validate.main([])
        else: print("no ground truth present — validation skipped")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="start", choices=STAGES, default=STAGES[0]); ap.add_argument("--to", choices=STAGES, default=STAGES[-1])
    ap.add_argument("--only", choices=STAGES); ap.add_argument("--budget", type=float, default=1e9)
    a = ap.parse_args(argv)
    todo = [a.only] if a.only else [s for s in STAGES[STAGES.index(a.start): STAGES.index(a.to) + 1] if s not in OPTIONAL]
    for s in todo:
        t = time.time(); print(f"== {s}", flush=True); run_stage(s, a.budget); print(f"== {s} done in {time.time() - t:.0f}s", flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
