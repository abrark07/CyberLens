"""Pipeline step 5b — Assurance sampling with stated confidence (SIH26157: "prioritisation of alert samples").

CyberLens ranks the cases most likely to hide a weakness. A ranking alone cannot say how much it might be missing, so each
entity-period is split into three strata and the unflagged one gets a statistically sized random sample:

  flagged     cases with a corroborated / partially corroborated finding     -> the evidence-ranked review queue
  judgement   cases with ambiguous / contradictory evidence                  -> examiner_judgement queue
  unflagged   everything else                                                -> assurance sample (this module)

Discovery sampling: if a fraction p or more of the unflagged cases are defective, a simple random sample of n cases
contains at least one defect with probability >= confidence (exact hypergeometric, not the normal approximation).
If the sample is clean, the same arithmetic gives an upper bound on the unflagged defect rate: "with 95% confidence,
fewer than X% of the cases CyberLens did not flag have this weakness". That is a defensible statement about the tool's
own blind spots, which a top-k list cannot make.

The sample is a seeded random permutation of the unflagged cases (seed = sha1 of entity + period), stored in full, so
the first n rows are the n-case sample for any n: the draw is reproducible, auditable and independent of the model.

usage:  python -m cyberlens.pipeline.sampling
"""
from __future__ import annotations
import hashlib, sys
import numpy as np, pandas as pd
from scipy.stats import hypergeom
from .common import WAREHOUSE, log_event

DEFAULT_P, DEFAULT_CONF, DRAW = 0.05, 0.95, 400


def required_sample(N: int, p: float = DEFAULT_P, conf: float = DEFAULT_CONF) -> int:
    """Smallest n such that P(no defect in n | D = ceil(pN) defects among N) <= 1 - conf."""
    if N <= 0: return 0
    D = max(1, int(np.ceil(p * N)))
    lo, hi = 1, N
    while lo < hi:
        mid = (lo + hi) // 2
        if hypergeom.pmf(0, N, D, mid) <= 1 - conf: hi = mid
        else: lo = mid + 1
    return lo


def clean_sample_bound(N: int, n: int, conf: float = DEFAULT_CONF) -> float:
    """Upper confidence bound on the defect rate when n sampled cases (of N) are all clean: the largest defect count
    that a clean sample of this size would still have produced with probability above 1 - confidence."""
    if N <= 0 or n <= 0: return 1.0
    n = min(n, N)
    lo, hi = 0, N
    while lo < hi:
        mid = (lo + hi) // 2
        if hypergeom.pmf(0, N, mid, n) <= 1 - conf: hi = mid
        else: lo = mid + 1
    return max(0, lo - 1) / N


def seed_of(cse: str, period: str) -> int:
    return int(hashlib.sha1(f"cyberlens-assurance|{cse}|{period}".encode()).hexdigest()[:8], 16)


def strata(F: pd.DataFrame, L: pd.DataFrame) -> pd.DataFrame:
    c = F[F.level == "case"]
    act = set(c[c.status.isin(["corroborated", "partially_corroborated"])].target_id)
    jud = set(c[c.status.isin(["contradictory", "ambiguous"])].target_id) - act
    L = L.copy()
    L["stratum"] = np.where(L.case_id.isin(act), "flagged", np.where(L.case_id.isin(jud), "judgement", "unflagged"))
    return L


def build(F: pd.DataFrame, L: pd.DataFrame):
    L = strata(F, L)
    plan, draws = [], []
    for (cse, per), g in L.groupby(["cse_id", "period"]):
        un = g[g.stratum == "unflagged"].sort_values("case_id")
        N = len(un)
        row = {"cse_id": cse, "period": per, "cases": len(g), "flagged": int((g.stratum == "flagged").sum()),
               "judgement": int((g.stratum == "judgement").sum()), "unflagged": N, "seed": seed_of(cse, per)}
        for p in (0.10, 0.05, 0.02, 0.01):
            row[f"n_for_{int(p * 100)}pct"] = required_sample(N, p)
        plan.append(row)
        order = np.random.default_rng(row["seed"]).permutation(N)[:DRAW]
        d = un.iloc[order][["case_id", "severity", "priority"]].reset_index(drop=True)
        d.insert(0, "order", np.arange(1, len(d) + 1)); d.insert(0, "period", per); d.insert(0, "cse_id", cse)
        draws.append(d)
    return pd.DataFrame(plan), pd.concat(draws, ignore_index=True), L


def main(argv=None):
    F = pd.read_parquet(WAREHOUSE / "scored_findings.parquet", columns=["level", "target_id", "status", "cse_id", "period"])
    L = pd.read_parquet(WAREHOUSE / "lifecycle", columns=["case_id", "cse_id", "period", "severity", "priority"])
    plan, draws, _ = build(F, L)
    plan.to_parquet(WAREHOUSE / "sampling_plan.parquet", index=False); draws.to_parquet(WAREHOUSE / "sampling_draw.parquet", index=False)
    print(plan.groupby("period")[["cases", "flagged", "judgement", "unflagged", "n_for_5pct", "n_for_2pct"]].sum().to_string())
    log_event("sampling", entity_periods=len(plan), default_p=DEFAULT_P, default_confidence=DEFAULT_CONF,
              median_n_5pct=float(plan.n_for_5pct.median()))


if __name__ == "__main__":
    main(sys.argv[1:])
