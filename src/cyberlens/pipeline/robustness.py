"""Sensitivity analysis — do the conclusions survive different threshold choices? (SIH26157 §8 validation)

Every numeric detector threshold in config/signals.yaml (floors, limits, shares, z-cut-offs, significance levels) is
multiplied by 0.8, 0.9, 1.1 and 1.2. For each setting the signals, triangulation and prioritisation stages are re-run
in an isolated copy of the warehouse (the real results are untouched) and compared with the baseline:

  rank stability   Spearman correlation of the entity ranking, and overlap of the top-3 entities, per period
  detection        entity AUC, hit@3, case precision@50, corroborated findings found for each injected weakness
  decoy handling   decoy cases still routed to an examiner rather than reported as weaknesses

Result: data/warehouse/validation/robustness.json, copied to docs/robustness.json (picked up by the validation report and the Validation page).
Takes about two minutes per setting; run it with  python -m cyberlens.run --only robustness
"""
from __future__ import annotations
import json, os, shutil, subprocess, sys, tempfile, time
import numpy as np, pandas as pd
from .common import WAREHOUSE, ROOT, log_event
from . import validate as V

SCALES = [0.8, 0.9, 1.1, 1.2]
DERIVED = {"_signal_parts", "signals.parquet", "findings.parquet", "rollups.parquet", "entity_evidence.parquet", "scored_findings.parquet",
           "sri_capability.parquet", "sri_overall.parquet", "review_queues.parquet", "audit_log.jsonl", "validation"}


def sandbox() -> str:
    tmp = tempfile.mkdtemp(prefix="cl_robust_")
    for e in WAREHOUSE.iterdir():
        if e.name not in DERIVED: os.symlink(e, os.path.join(tmp, e.name))
    return tmp


def run_scale(scale: float) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, str]:
    tmp = sandbox()
    env = {**os.environ, "CYBERLENS_WAREHOUSE": tmp, "CYBERLENS_PARAM_SCALE": str(scale), "PYTHONWARNINGS": "ignore"}
    r = subprocess.run([sys.executable, "-m", "cyberlens.run", "--from", "signals", "--to", "prioritise"], env=env, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(f"scale {scale} failed:\n{r.stderr[-1500:]}")
    from pathlib import Path
    gt, F, O, feat, L, S = V.load(Path(tmp))
    return gt, F, O, feat, L, S, tmp


def metrics(gt, F, O, feat, L, S, base_O=None) -> dict:
    ent, _ = V.entity_ranking(gt, O, feat)
    _, A = V.alert_sampling(gt, F, L)
    W = V.weakness_table(gt, F, S)
    real = W[W.injection != "DECOY-FASTAUTO"]
    dec = W[W.injection == "DECOY-FASTAUTO"]
    m = {"entity_auc": ent["cyberlens_sri"]["auc"], "entity_hit_at_3": ent["cyberlens_sri"]["hit_at_3"],
         "case_precision_at_50": float(A.loc[50, "cyberlens_precision"]), "case_recall_at_100": float(A.loc[100, "cyberlens_recall"]),
         "weaknesses_actionable": round(float((real.corroborated + real.partially_corroborated).mean()), 3),
         "weaknesses_corroborated": round(float(real.corroborated.mean()), 3),
         "decoy_not_reported_as_weakness": round(float(1 - (dec.corroborated + dec.partially_corroborated).mean()), 3) if len(dec) else None,
         "corroborated_findings": int((F.status == "corroborated").sum())}
    if base_O is not None:
        a = O.merge(base_O, on=["cse_id", "period"], suffixes=("", "_base"))
        m["rank_spearman"] = round(float(np.mean([g.sri_overall.corr(g.sri_overall_base, method="spearman") for _, g in a.groupby("period")])), 4)
        top = lambda d, c: {p: set(g.sort_values(c, ascending=False).cse_id.head(3)) for p, g in d.groupby("period")}
        t1, t0 = top(O, "sri_overall"), top(base_O, "sri_overall")
        m["top3_overlap"] = round(float(np.mean([len(t1[p] & t0[p]) / 3 for p in t0])), 3)
    return m


def main(argv=None):
    t0 = time.time()
    base = V.load()
    base_O = base[2]
    rows = [{"scale": 1.0, **metrics(*base, base_O=base_O), "rank_spearman": 1.0, "top3_overlap": 1.0}]
    print("baseline", rows[0], flush=True)
    for sc in SCALES:
        *loaded, tmp = run_scale(sc)
        try:
            rows.append({"scale": sc, **metrics(*loaded, base_O=base_O)})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        print(sc, rows[-1], f"({time.time() - t0:.0f}s)", flush=True)
    R = pd.DataFrame(rows).sort_values("scale")
    rep = {"scales": R.to_dict("records"),
           "summary": {"min_rank_spearman": float(R.rank_spearman.min()), "min_top3_overlap": float(R.top3_overlap.min()),
                       "auc_range": [float(R.entity_auc.min()), float(R.entity_auc.max())],
                       "min_weaknesses_actionable": float(R.weaknesses_actionable.min()),
                       "min_decoy_not_reported": float(R.decoy_not_reported_as_weakness.min())},
           "note": "All numeric detector thresholds scaled together by the factor shown; results re-computed end to end in an isolated warehouse."}
    out = WAREHOUSE / "validation"; out.mkdir(exist_ok=True)
    (out / "robustness.json").write_text(json.dumps(rep, indent=2))
    (ROOT / "docs" / "robustness.json").write_text(json.dumps(rep, indent=2))
    log_event("robustness", scales=SCALES, summary=rep["summary"])
    print(json.dumps(rep["summary"], indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
