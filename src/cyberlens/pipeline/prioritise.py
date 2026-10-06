"""Pipeline step 5 — Evidence-aware prioritisation, Supervisory Risk Indicator (SRI) and review queues.

score = impact x strength x corroboration x persistence x dq          (every factor stored — FR-13)
  impact        entity: 1.0 | case: severity/CII | asset: criticality | analyst .8 | control .9
  strength      finding strength (mean of its supporting-dimension strengths)
  corroboration {1: .4, 2: .7, 3: .9, 4+: 1.0} by supporting dims; ambiguous capped at .4, contradictory .3
  persistence   1 + .25 x (consecutive periods the same target/capability was flagged - 1), max 1.75
  dq            data-quality multiplier in [.5, 1]

SRI (per CSE, period, capability) = 100 x (1 - (1 - s_entity) x prod_top5(1 - .2 x s_target))
Overall SRI = mean of the 8 capability SRIs; 'confidence' = share contributed by corroborated findings.

Review queues (FR-10): entity | control (incl. monitoring coverage of assets) | process (capability areas,
analyst practice) | alert_sample (cases, globally evidence-ranked) | alert_sample_by_entity (top 10 cases per CSE)
— plus 'examiner_judgement' for ambiguous/contradictory findings, which are routed to humans, never discarded.

usage:  python -m cyberlens.pipeline.prioritise [--top 50]
"""
from __future__ import annotations
import argparse, sys
import numpy as np, pandas as pd
from .common import WAREHOUSE, load_yaml, log_event

CAPS = list(load_yaml("signals.yaml")["capabilities"])
CORR = {0: .2, 1: .4, 2: .7, 3: .9}
SEV_W = {"low": .4, "medium": .6, "high": .85, "critical": 1.0}
QUEUE_OF = {"entity": "process", "case": "alert_sample", "asset": "control", "control": "control", "analyst": "process"}


def persistence(F: pd.DataFrame) -> pd.Series:
    """Consecutive-period run length of the same (level, target, capability) being flagged (non-ambiguous)."""
    periods = sorted(F.period.unique()); pidx = {p: i for i, p in enumerate(periods)}
    f = F[F.status.isin(["corroborated", "partially_corroborated"])][["level", "target_id", "capability", "period"]]
    seen = set(zip(f.level, f.target_id, f.capability, f.period.map(pidx)))
    run = []
    for lv, t, c, p in zip(F.level, F.target_id, F.capability, F.period.map(pidx)):
        n = 1
        while (lv, t, c, p - n) in seen: n += 1
        run.append(n)
    return pd.Series(run, index=F.index)


def impact(F: pd.DataFrame) -> pd.Series:
    L = pd.read_parquet(WAREHOUSE / "lifecycle", columns=["case_id", "severity", "any_cii"]).set_index("case_id")
    A = pd.read_parquet(WAREHOUSE / "assets", columns=["asset_id", "criticality"]).drop_duplicates("asset_id").set_index("asset_id").criticality
    imp = pd.Series(1.0, index=F.index)
    c = F.level == "case"
    sev = F.loc[c, "target_id"].map(L.severity).map(SEV_W).fillna(.6)
    imp[c] = np.clip(sev + .15 * F.loc[c, "target_id"].map(L.any_cii).fillna(False).astype(float), 0, 1)
    a = F.level == "asset"; imp[a] = F.loc[a, "target_id"].map(A).fillna(2) / 4
    imp[F.level == "analyst"] = .8; imp[F.level == "control"] = .9
    return imp


def score(F: pd.DataFrame) -> pd.DataFrame:
    F = F.copy()
    F["f_impact"] = impact(F)
    F["f_strength"] = F.strength.clip(0, 1)
    corr = F.n_supporting_dims.clip(upper=3).map(CORR).where(F.n_supporting_dims < 4, 1.0)
    corr = np.where(F.status == "ambiguous", np.minimum(corr, .4), corr)
    F["f_corroboration"] = np.where(F.status == "contradictory", .3, corr)
    F["run_periods"] = persistence(F)
    F["f_persistence"] = np.minimum(1 + .25 * (F.run_periods - 1), 1.75)
    F["f_dq"] = F.dq_score.clip(.5, 1)
    F["score"] = F.f_impact * F.f_strength * F.f_corroboration * F.f_persistence * F.f_dq / 1.75   # normalised to [0,1]
    return F


def sri(F: pd.DataFrame) -> pd.DataFrame:
    rows = []
    ent = F[F.level == "entity"].set_index(["cse_id", "period", "capability"])
    tgt = F[(F.level != "entity") & F.status.isin(["corroborated", "partially_corroborated"])]   # ambiguous evidence goes to examiners, not into risk
    top = (tgt.sort_values("score", ascending=False).groupby(["cse_id", "period", "capability"]).head(5)
              .groupby(["cse_id", "period", "capability"]).score.apply(lambda s: float(np.prod(1 - .2 * s))))
    keys = set(ent.index) | set(top.index)
    for (cse, per, cap) in keys:
        e = ent.loc[(cse, per, cap)] if (cse, per, cap) in ent.index else None
        se = 0.0 if e is None or e.status == "contradictory" else float(e.score)
        val = 100 * (1 - (1 - se) * top.get((cse, per, cap), 1.0))
        rows.append({"cse_id": cse, "period": per, "capability": cap, "sri": val,
                     "entity_status": None if e is None else e.status, "entity_score": se,
                     "corroborated_share": (se if e is not None and e.status == "corroborated" else 0) / max(se, 1e-9) if se else 0.0})
    S = pd.DataFrame(rows)
    grid = pd.MultiIndex.from_product([sorted(F.cse_id.unique()), sorted(F.period.unique()), CAPS], names=["cse_id", "period", "capability"])
    S = S.set_index(["cse_id", "period", "capability"]).reindex(grid).reset_index()
    S["sri"] = S.sri.fillna(0.0); S["corroborated_share"] = S.corroborated_share.fillna(0.0)
    overall = S.groupby(["cse_id", "period"]).agg(sri_overall=("sri", "mean"), sri_max=("sri", "max"),
                                                  top_capability=("sri", lambda s: S.loc[s.idxmax(), "capability"]),
                                                  confidence=("corroborated_share", "mean")).reset_index()
    overall["rank_in_period"] = overall.groupby("period").sri_overall.rank(ascending=False, method="first").astype(int)
    return S, overall


def queues(F: pd.DataFrame, overall: pd.DataFrame, top: int) -> pd.DataFrame:
    out = []
    ov = overall.sort_values(["period", "rank_in_period"])
    for r in ov.itertuples():
        out.append({"queue": "entity", "period": r.period, "rank": r.rank_in_period, "cse_id": r.cse_id, "target_id": r.cse_id,
                    "finding_id": None, "score": r.sri_overall / 100, "status": None, "capability": r.top_capability,
                    "why": f"SRI {r.sri_overall:.1f} (max {r.sri_max:.1f} in {r.top_capability})"})
    actionable = F[F.status.isin(["corroborated", "partially_corroborated"])]
    for per, g in actionable.groupby("period"):
        for q in ["control", "process", "alert_sample"]:
            gq = g[g.level.map(QUEUE_OF) == q].sort_values("score", ascending=False).head(top)   # global: purely evidence-ranked
            for i, r in enumerate(gq.itertuples(), 1):
                out.append({"queue": q, "period": per, "rank": i, "cse_id": r.cse_id, "target_id": r.target_id, "finding_id": r.finding_id,
                            "score": r.score, "status": r.status, "capability": r.capability, "why": r.rationale[:300]})
        # entity-scoped sample sets: the strongest cases for each CSE, for the examiner reviewing that entity
        cs = g[g.level == "case"].sort_values("score", ascending=False).groupby("cse_id").head(10)
        for cse, gc in cs.groupby("cse_id"):
            for i, r in enumerate(gc.itertuples(), 1):
                out.append({"queue": "alert_sample_by_entity", "period": per, "rank": i, "cse_id": cse, "target_id": r.target_id,
                            "finding_id": r.finding_id, "score": r.score, "status": r.status, "capability": r.capability, "why": r.rationale[:300]})
    # examiner judgement: ambiguous/contradictory routed to humans — strongest first, stratified across entities
    jud = F[F.status.isin(["contradictory", "ambiguous"])].sort_values("strength", ascending=False)
    for per, g in jud.groupby("period"):
        pick = g.groupby(["cse_id", "status"]).head(max(1, top // 24)).sort_values("strength", ascending=False).head(top)
        for i, r in enumerate(pick.itertuples(), 1):
            out.append({"queue": "examiner_judgement", "period": per, "rank": i, "cse_id": r.cse_id, "target_id": r.target_id,
                        "finding_id": r.finding_id, "score": r.score, "status": r.status, "capability": r.capability, "why": r.rationale[:300]})
    return pd.DataFrame(out)


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--top", type=int, default=50); a = ap.parse_args(argv)
    F = score(pd.read_parquet(WAREHOUSE / "findings.parquet"))
    S, overall = sri(F)
    Q = queues(F, overall, a.top)
    F.to_parquet(WAREHOUSE / "scored_findings.parquet", index=False)
    S.to_parquet(WAREHOUSE / "sri_capability.parquet", index=False); overall.to_parquet(WAREHOUSE / "sri_overall.parquet", index=False)
    Q.to_parquet(WAREHOUSE / "review_queues.parquet", index=False)
    last = overall[overall.period == overall.period.max()].sort_values("rank_in_period")
    print("SRI latest period:\n", last[["rank_in_period", "cse_id", "sri_overall", "sri_max", "top_capability"]].round(1).to_string(index=False))
    print(Q.groupby(["queue"]).size().to_string())
    log_event("prioritise", top=a.top, n_scored=len(F), latest_ranking=last.cse_id.tolist())


if __name__ == "__main__":
    main(sys.argv[1:])
