"""Blind examiner review: the non-circular check that SIH26157 §8 asks for ("validation against manual review").

1. export: draws a shuffled review pack of cases from one month: cases CyberLens put in a review queue, cases it sent
   to "needs judgement", and random cases it did NOT flag. The pack shows only the raw case facts from the submission,
   never CyberLens's verdict, score or reasoning. The verdicts go to a separate key file the examiners do not open.
2. Examiners (mentors, faculty, anyone with SOC experience; ideally 2–3 people working independently) fill in the
   `examiner_verdict` column for each case: concern / no_concern / unsure, plus an optional note.
3. score: compares the filled sheet(s) with the key. Reports agreement, Cohen's kappa, CyberLens precision against
   the examiners, how many examiner concerns CyberLens missed, and agreement between examiners.

usage:
  python scripts/validation/blind_review.py export --period 2026-09 --n 40 --out review/pack.csv
  python scripts/validation/blind_review.py score --key review/pack.key.json review/pack_examinerA.csv [review/pack_examinerB.csv]
"""
from __future__ import annotations
import argparse, json, pathlib, sys
import numpy as np, pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

FACTS = ["case_id", "cse_id", "priority", "severity", "category", "max_asset_criticality", "any_cii", "environment",
         "n_alerts", "opened_at", "time_to_ack_min", "n_investigative", "n_notes", "has_escalation", "escalation_unacked",
         "has_response", "has_remediation", "root_cause_recorded", "disposition", "time_to_close_min", "sla_target_min",
         "closed_by", "reassignment_count", "reopen_count"]
GUIDE = ("For each case, judge from the facts alone whether the SOC's handling shows an execution gap a supervisor should "
         "follow up (for example: a serious alert closed without investigation, escalation or response; a closure too fast "
         "to be credible; missing records). Write concern, no_concern or unsure in examiner_verdict. Do not look at CyberLens.")


def export(period: str, n: int, out: pathlib.Path, seed: int):
    from cyberlens.pipeline.common import WAREHOUSE
    from cyberlens.pipeline import sampling as SP
    F = pd.read_parquet(WAREHOUSE / "scored_findings.parquet", columns=["level", "target_id", "status", "score", "period", "cse_id"])
    L = pd.read_parquet(WAREHOUSE / "lifecycle")
    L = L[L.period == period]
    Ls = SP.strata(F[F.period == period], L)
    rng = np.random.default_rng(seed)
    cf = F[(F.level == "case") & (F.period == period)].sort_values("score", ascending=False)
    flagged = cf[cf.status.isin(["corroborated", "partially_corroborated"])].drop_duplicates("target_id")
    judge = cf[cf.status.isin(["contradictory", "ambiguous"])].drop_duplicates("target_id")
    k_f, k_j = n // 2, n // 4
    pick_f = flagged.groupby("cse_id").head(max(1, k_f // 6)).head(k_f).target_id.tolist()      # spread across entities
    pick_j = judge.sample(min(k_j, len(judge)), random_state=seed).target_id.tolist()
    un = Ls[Ls.stratum == "unflagged"]
    pick_u = un.sample(n - len(pick_f) - len(pick_j), random_state=seed).case_id.tolist()
    key = {c: "flagged" for c in pick_f} | {c: "needs_judgement" for c in pick_j} | {c: "not_flagged" for c in pick_u}
    P = L[L.case_id.isin(key)][FACTS].copy()
    P = P.sample(frac=1, random_state=int(rng.integers(1e9))).reset_index(drop=True)
    P.insert(0, "item", range(1, len(P) + 1))
    for col in ("time_to_ack_min", "time_to_close_min"): P[col] = P[col].round(1)
    P["examiner_verdict"] = ""; P["examiner_note"] = ""
    out.parent.mkdir(parents=True, exist_ok=True)
    P.to_csv(out, index=False)
    out.with_suffix(".key.json").write_text(json.dumps({"period": period, "seed": seed, "verdicts": key}, indent=1))
    out.with_suffix(".README.txt").write_text(GUIDE + "\n")
    print(f"{len(P)} cases -> {out}  (key: {out.with_suffix('.key.json').name}; keep it away from the examiners)")


def kappa(a, b):
    a, b = pd.Series(a), pd.Series(b); cats = sorted(set(a) | set(b))
    po = float((a == b).mean()); pe = sum(float((a == c).mean()) * float((b == c).mean()) for c in cats)
    return (po - pe) / (1 - pe) if pe < 1 else 1.0


def score(key_path: pathlib.Path, sheets: list[pathlib.Path]):
    key = json.loads(key_path.read_text())["verdicts"]
    res, verdicts = {}, {}
    for s in sheets:
        D = pd.read_csv(s, dtype=str)
        D["examiner_verdict"] = D.examiner_verdict.str.strip().str.lower()
        D = D[D.examiner_verdict.isin(["concern", "no_concern", "unsure"])]
        D["tool"] = D.case_id.map(key)
        verdicts[s.stem] = D.set_index("case_id").examiner_verdict
        d = D[D.examiner_verdict != "unsure"]
        tool_pos = d.tool == "flagged"; ex_pos = d.examiner_verdict == "concern"
        res[s.stem] = {
            "reviewed": int(len(D)), "unsure": int((D.examiner_verdict == "unsure").sum()),
            "agreement": round(float((tool_pos == ex_pos).mean()), 3),
            "cohens_kappa": round(kappa(tool_pos, ex_pos), 3),
            "precision_of_cyberlens_flags": round(float(ex_pos[tool_pos].mean()), 3) if tool_pos.any() else None,
            "examiner_concerns_missed_by_cyberlens": int((ex_pos & (d.tool == "not_flagged")).sum()),
            "concern_rate_needs_judgement": round(float(ex_pos[d.tool == "needs_judgement"].mean()), 3) if (d.tool == "needs_judgement").any() else None,
            "concern_rate_not_flagged": round(float(ex_pos[d.tool == "not_flagged"].mean()), 3) if (d.tool == "not_flagged").any() else None}
    if len(verdicts) >= 2:
        names = list(verdicts); a, b = verdicts[names[0]], verdicts[names[1]]
        common = a.index.intersection(b.index)
        res["inter_examiner"] = {"cases": int(len(common)), "agreement": round(float((a[common] == b[common]).mean()), 3),
                                 "cohens_kappa": round(kappa(a[common], b[common]), 3)}
    L = ["# Blind examiner review", "", "Examiners judged raw case facts without seeing CyberLens's verdicts "
         "(`scripts/validation/blind_review.py`).", "", "| Examiner | Cases | Agreement | Cohen's kappa | Precision of CyberLens flags | Concerns CyberLens missed |",
         "|---|---|---|---|---|---|"]
    for k, v in res.items():
        if k == "inter_examiner": continue
        L.append(f"| {k} | {v['reviewed']} | {v['agreement']:.0%} | {v['cohens_kappa']:.2f} | "
                 f"{'—' if v['precision_of_cyberlens_flags'] is None else format(v['precision_of_cyberlens_flags'], '.0%')} | {v['examiner_concerns_missed_by_cyberlens']} |")
    if "inter_examiner" in res:
        ie = res["inter_examiner"]; L += ["", f"Agreement between examiners: {ie['agreement']:.0%} (kappa {ie['cohens_kappa']:.2f}) on {ie['cases']} cases."]
    (ROOT / "docs/BLIND_REVIEW.md").write_text("\n".join(L) + "\n")
    print(json.dumps(res, indent=1))


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export"); e.add_argument("--period", default="2026-09"); e.add_argument("--n", type=int, default=40)
    e.add_argument("--out", default="review/pack.csv"); e.add_argument("--seed", type=int, default=7)
    s = sub.add_parser("score"); s.add_argument("--key", required=True); s.add_argument("sheets", nargs="+")
    a = ap.parse_args()
    if a.cmd == "export": export(a.period, a.n, pathlib.Path(a.out), a.seed)
    else: score(pathlib.Path(a.key), [pathlib.Path(x) for x in a.sheets])


if __name__ == "__main__":
    main()
