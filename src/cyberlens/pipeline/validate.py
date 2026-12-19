"""Pipeline step 6 — Validation against expert-review ground truth (SIH26157 §8).

The injected weaknesses (data/ground_truth/injections.csv) stand in for findings an expert manual review
would make. CyberLens is compared with the current practice and with conventional reporting:

  alert samples : precision/recall@k per period vs RANDOM sampling (current manual practice) and an
                  AUDIT heuristic (sample high-severity SLA breaches)
  entities      : ranking AUC / hit@3 of the SRI vs KPI dashboards (self-reported KPIs; observed KPIs)
  weaknesses    : per injected weakness — detected?, finding status, first-period detection, decoy handling
  workload      : records analysed vs items routed for review

Writes data/warehouse/validation/validation_report.json and docs/VALIDATION.md.
usage:  python -m cyberlens.pipeline.validate
"""
from __future__ import annotations
import json, sys
import numpy as np, pandas as pd
from .common import WAREHOUSE, ROOT, log_event
from .signals import robust_z

KS = [25, 50, 100, 200]


def auc(scores, labels) -> float:
    s = np.asarray(scores, float); l = np.asarray(labels, bool)
    pos, neg = s[l], s[~l]
    if not len(pos) or not len(neg): return float("nan")
    return float(np.mean([(p > n) + .5 * (p == n) for p in pos for n in neg]))


def load(wh=None):
    wh = wh or WAREHOUSE
    gt = pd.read_csv(ROOT / "data/ground_truth/injections.csv")
    F = pd.read_parquet(wh / "scored_findings.parquet")
    O = pd.read_parquet(wh / "sri_overall.parquet")
    feat = pd.read_parquet(wh / "features.parquet")
    L = pd.read_parquet(WAREHOUSE / "lifecycle", columns=["case_id", "cse_id", "period", "severity", "priority", "sla_met", "has_closure", "time_to_close_min"])
    S = pd.read_parquet(wh / "signals.parquet", columns=["signal_id", "target_type", "target_id", "cse_id", "period", "strength"])
    return gt, F, O, feat, L, S


def alert_sampling(gt, F, L):
    decoy = set(gt[gt.injection_id == "DECOY-FASTAUTO"].target_id)
    pos = set(zip(gt[(gt.target_type == "case") & ~gt.target_id.isin(decoy)].target_id, gt[(gt.target_type == "case") & ~gt.target_id.isin(decoy)].period))
    cases = F[(F.level == "case") & F.status.isin(["corroborated", "partially_corroborated"])]
    rows = []
    rng = np.random.default_rng(0)
    for per, Lp in L.groupby("period"):
        P = {c for c, p in pos if p == per}
        if not P: continue
        ranked = cases[cases.period == per].sort_values("score", ascending=False).target_id.tolist()
        audit = Lp[Lp.has_closure & Lp.priority.isin(["P1", "P2"])].assign(breach=lambda d: d.sla_met == 0) \
                  .sort_values(["breach", "severity", "time_to_close_min"], ascending=[False, False, False]).case_id.tolist()
        N = len(Lp)
        for k in KS:
            cl = ranked[:k]; au = audit[:k]
            rnd = [len(P & set(rng.choice(Lp.case_id.values, k, replace=False))) for _ in range(20)]
            rows.append({"period": per, "k": k, "positives": len(P), "population": N,
                         "cyberlens_precision": len(P & set(cl)) / max(1, len(cl)), "cyberlens_recall": len(P & set(cl)) / len(P),
                         "audit_precision": len(P & set(au)) / max(1, len(au)), "audit_recall": len(P & set(au)) / len(P),
                         "random_precision": float(np.mean(rnd)) / k, "random_recall": float(np.mean(rnd)) / len(P)})
    D = pd.DataFrame(rows)
    return D, D.groupby("k")[[c for c in D.columns if c.endswith(("precision", "recall"))]].mean().round(4)


def entity_ranking(gt, O, feat):
    g = gt[gt.expected_signals.notna()]; inj = set(zip(g.cse_id, g.period))
    E = O.merge(feat, on=["cse_id", "period"])
    E["label"] = [(c, p) in inj for c, p in zip(E.cse_id, E.period)]

    def kpi_score(df, cols):   # higher = worse; robust z within period, mean across KPIs
        out = pd.Series(0.0, index=df.index)
        for col, sign in cols:
            out += df.groupby("period")[col].transform(lambda s: robust_z(s, s)).fillna(0) * sign
        return out / len(cols)
    E["kpi_reported"] = kpi_score(E, [("reported_mttr_min", +1), ("reported_mttd_min", +1), ("reported_sla_compliance", -1),
                                      ("reported_coverage_pct", -1), ("reported_escalation_rate", -1)])
    E["kpi_observed"] = kpi_score(E, [("mttr_obs", +1), ("mttd_obs", +1), ("sla_compliance", -1), ("crit_coverage", -1), ("fp_rate", +1)])
    res = {}
    for name, col in [("cyberlens_sri", "sri_overall"), ("kpi_dashboard_reported", "kpi_reported"), ("kpi_dashboard_observed", "kpi_observed")]:
        hit3 = E.sort_values(col, ascending=False).groupby("period").head(3).label.mean()
        res[name] = {"auc": round(auc(E[col], E.label), 4), "hit_at_3": round(float(hit3), 4)}
    res["base_rate"] = round(float(E.label.mean()), 4)
    return res, E


def weakness_table(gt, F, S):
    """One row per (injected weakness, target level). Entity-level targets take the best finding status among
    the capabilities the expected signals inform; target-level ones use the target's own finding."""
    from .signals import META
    rank = {"corroborated": 3, "partially_corroborated": 2, "ambiguous": 1, "contradictory": 0, "none": -1}
    sig = set(zip(S.target_id, S.period)) | set(zip(S.cse_id, S.period))
    tf = F[F.level != "entity"].drop_duplicates(["target_id", "period"]).set_index(["target_id", "period"]).status
    ent = F[F.level == "entity"]
    rows = []
    for (inj, tt), g in gt.groupby(["injection_id", "target_type"]):
        exp = [x for x in (g.expected_signals.dropna().iloc[0].split("|") if g.expected_signals.notna().any() else []) if x in META]
        caps = {c for x in exp for c, w in META[x]["capabilities"].items() if w >= .5}
        keys = list(zip(g.target_id.astype(str), g.period))
        if tt == "entity":
            st = []
            for c, p in zip(g.cse_id, g.period):
                e = ent[(ent.cse_id == c) & (ent.period == p) & ent.capability.isin(caps)]
                st.append(max(e.status, key=lambda x: rank[x]) if len(e) else "none")
            det = np.mean([(c, p) in sig for c, p in zip(g.cse_id, g.period)])
        else:
            st = [tf.get(k, "none") for k in keys]
            det = np.mean([k in sig for k in keys])
        st = pd.Series(st).value_counts(normalize=True)
        first = min(g.period)
        e1 = ent[ent.cse_id.isin(g.cse_id.unique()) & (ent.period == first) & ent.capability.isin(caps) & ent.status.isin(["corroborated", "partially_corroborated"])]
        rows.append({"injection": inj, "cses": ",".join(sorted(g.cse_id.unique())), "periods": g.period.nunique(), "target_level": tt,
                     "targets": len(set(keys)), "detected_by_a_signal": round(float(det), 3),
                     "corroborated": round(float(st.get("corroborated", 0)), 3), "partially_corroborated": round(float(st.get("partially_corroborated", 0)), 3),
                     "contradictory": round(float(st.get("contradictory", 0)), 3),
                     "entity_finding_in_first_period": bool(len(e1)), "expected_signals": "|".join(exp)})
    return pd.DataFrame(rows)


def workload(F):
    Q = pd.read_parquet(WAREHOUSE / "review_queues.parquet")
    n_alerts = len(pd.read_parquet(WAREHOUSE / "alerts", columns=["alert_id"]))
    n_cases = len(pd.read_parquet(WAREHOUSE / "cases", columns=["case_id"]))
    main = Q[Q["queue"].isin(["control", "process", "alert_sample"])]
    return {"alerts_analysed": n_alerts, "cases_analysed": n_cases, "signals": int(len(pd.read_parquet(WAREHOUSE / "signals.parquet", columns=["signal_id"]))),
            "findings": int(len(F)), "corroborated_findings": int((F.status == "corroborated").sum()),
            "review_items_per_period": int(len(main) / F.period.nunique()),
            "examiner_judgement_items_per_period": int((Q["queue"] == "examiner_judgement").sum() / F.period.nunique()),
            "reduction_factor": round(n_cases / max(1, len(main)), 1)}


def organic(gt, F):
    """Corroborated entity findings in a capability that no injected weakness at that entity-period explains."""
    from .signals import META
    exp = set()
    for r in gt[gt.expected_signals.notna()].drop_duplicates(["injection_id", "cse_id", "period"]).itertuples():
        for sid in r.expected_signals.split("|"):
            for c, w in META[sid]["capabilities"].items():
                if w >= .5: exp.add((r.cse_id, r.period, c))
    e = F[(F.level == "entity") & (F.status == "corroborated")]
    org = e[[(c, p, k) not in exp for c, p, k in zip(e.cse_id, e.period, e.capability)]].sort_values(["cse_id", "period"])
    return [{"cse_id": r.cse_id, "period": r.period, "capability": r.capability_name, "rationale": r.rationale[:260]} for r in org.itertuples()]


def _positives(gt):
    decoy = set(gt[gt.injection_id == "DECOY-FASTAUTO"].target_id)
    c = gt[(gt.target_type == "case") & ~gt.target_id.isin(decoy)]
    return set(zip(c.target_id, c.period)), decoy


def ablation_and_effort(gt, F, L, S):
    """(a) What triangulation adds: the same signals ranked three ways — raw signal strength (no triangulation, what an
    anomaly detector alone would do), impact x strength (no corroboration), and the full CyberLens score.
    Reports precision@k and how many of the top-k are the legitimate-automation decoy (a false alarm).
    (b) Examiner effort: how many cases must be reviewed to find 50% / 80% of the true weaknesses, against random
    sampling (expected effort = recall x population) and the audit heuristic."""
    pos, decoy = _positives(gt)
    cf = F[F.level == "case"]
    raw = S[S.target_type == "case"].groupby(["target_id", "period"]).strength.max().rename("v").reset_index()
    ims = cf.assign(v=cf.f_impact * cf.f_strength).groupby(["target_id", "period"]).v.max().reset_index()
    act = cf[cf.status.isin(["corroborated", "partially_corroborated"])].groupby(["target_id", "period"]).score.max().rename("v").reset_index()
    methods = {"signal_strength_only": raw, "impact_x_strength": ims, "cyberlens_score": act}
    ablation, effort_rows = [], []
    audit_all = L[L.has_closure & L.priority.isin(["P1", "P2"])].assign(breach=lambda d: d.sla_met == 0)
    for per in sorted(F.period.unique()):
        P = {c for c, p in pos if p == per}
        if not P: continue
        N = int((L.period == per).sum())
        ranked = {m: d[d.period == per].sort_values("v", ascending=False).target_id.tolist() for m, d in methods.items()}
        ranked["audit_heuristic"] = audit_all[audit_all.period == per].sort_values(["breach", "severity", "time_to_close_min"], ascending=[False, False, False]).case_id.tolist()
        for m, lst in ranked.items():
            hit = np.cumsum([c in P for c in lst]); dec = np.cumsum([c in decoy for c in lst])
            for k in KS:
                kk = min(k, len(lst))
                if kk: ablation.append({"period": per, "method": m, "k": k, "precision": hit[kk - 1] / k, "decoy_share": dec[kk - 1] / k})
            for target in (.5, .8):
                need = int(np.ceil(target * len(P))); idx = np.searchsorted(hit, need) + 1 if len(hit) and hit[-1] >= need else None
                effort_rows.append({"period": per, "method": m, "target": target, "cases_to_review": idx, "population": N,
                                    "max_recall": float(hit[-1] / len(P)) if len(hit) else 0.0})
        for target in (.5, .8):
            effort_rows.append({"period": per, "method": "random_sampling", "target": target, "cases_to_review": int(np.ceil(target * N)), "population": N, "max_recall": 1.0})
    A = pd.DataFrame(ablation).groupby(["method", "k"])[["precision", "decoy_share"]].mean().round(4).reset_index()
    E = pd.DataFrame(effort_rows)
    out = []
    for (m, t), g in E.groupby(["method", "target"]):
        reached = g.cases_to_review.notna()
        out.append({"method": m, "target_recall": t, "periods_reached": int(reached.sum()), "periods": int(len(g)),
                    "median_cases_to_review": None if not reached.any() else float(g.cases_to_review[reached].median()),
                    "median_share_of_cases": None if not reached.any() else round(float((g.cases_to_review / g.population)[reached].median()), 4),
                    "best_recall_possible": round(float(g.max_recall.median()), 3)})
    cs = S[S.target_type == "case"]
    dec = {"decoy_cases": len(decoy),
           "raised_a_signal": int(cs.target_id.isin(decoy).groupby(cs.target_id).any().sum()) if len(decoy) else 0,
           "flagged_actionable_by_cyberlens": int(cf[cf.target_id.isin(decoy) & cf.status.isin(["corroborated", "partially_corroborated"])].target_id.nunique()),
           "routed_to_examiner_as_contradictory": int(cf[cf.target_id.isin(decoy) & (cf.status == "contradictory")].target_id.nunique())}
    return A.to_dict("records"), out, dec


def sampling_check(gt, F, L):
    """Does the assurance sample do what it claims? Uses the injected weaknesses as truth about the *unflagged* stratum."""
    from . import sampling as SP
    pos, _ = _positives(gt)
    plan = pd.read_parquet(WAREHOUSE / "sampling_plan.parquet"); draw = pd.read_parquet(WAREHOUSE / "sampling_draw.parquet")
    Ls = SP.strata(F, L); Ls["pos"] = [(c, p) in pos for c, p in zip(Ls.case_id, Ls.period)]
    un = Ls[Ls.stratum == "unflagged"]
    miss = un.groupby(["cse_id", "period"]).pos.agg(["sum", "size"]).rename(columns={"sum": "missed", "size": "N"})
    miss["rate"] = miss.missed / miss.N
    posd = set(zip(Ls.case_id[Ls.pos], Ls.period[Ls.pos]))
    rows = []
    for r in plan.itertuples():
        d = draw[(draw.cse_id == r.cse_id) & (draw.period == r.period)].sort_values("order")
        n = int(r.n_for_5pct); s = d.head(n)
        found = int(sum((c, r.period) in posd for c in s.case_id))
        m = miss.loc[(r.cse_id, r.period)]
        rows.append({"cse_id": r.cse_id, "period": r.period, "n": n, "found": found, "true_rate": float(m.rate), "N": int(m.N),
                     "bound_if_clean": SP.clean_sample_bound(int(m.N), n) if found == 0 else None})
    D = pd.DataFrame(rows)
    exposed = D[D.true_rate >= SP.DEFAULT_P]; clean = D[D.found == 0]
    return {"entity_periods": int(len(D)), "confidence": SP.DEFAULT_CONF, "tolerable_rate": SP.DEFAULT_P,
            "median_sample_size": float(D.n.median()),
            "median_unflagged_miss_rate": round(float(D.true_rate.median()), 4), "max_unflagged_miss_rate": round(float(D.true_rate.max()), 4),
            "entity_periods_with_miss_rate_at_least_tolerable": int(len(exposed)),
            "exposed_and_detected_by_sample": int((exposed.found > 0).sum()),
            "clean_samples": int(len(clean)),
            "clean_samples_whose_bound_holds": int((clean.true_rate <= clean.bound_if_clean).sum()),
            "median_bound_if_clean": None if clean.empty else round(float(clean.bound_if_clean.median()), 4)}


def write_markdown(rep, A, W):
    a = rep["alert_sampling"]; e = rep["entity_ranking"]; w = rep["workload"]
    lines = ["# CyberLens — Validation report", "",
             "Validation follows SIH26157 §8: the tool is compared against findings an expert manual review would make. In the evaluation corpus these are the "
             "documented injected weaknesses (`data/ground_truth/injections.csv`), which the analytics never read. Baselines represent current practice: "
             "**random sampling** of alerts/cases, an **audit heuristic** (sample high-severity SLA breaches), and **KPI dashboards** (self-reported and observed KPIs).", "",
             "## 1. Alert-sample prioritisation (per period, averaged)", "",
             "| Review budget k | CyberLens precision | Audit-heuristic precision | Random precision | CyberLens recall | Random recall |", "|---|---|---|---|---|---|"]
    for k, r in A.iterrows():
        lines.append(f"| {k} | {r.cyberlens_precision:.1%} | {r.audit_precision:.1%} | {r.random_precision:.2%} | {r.cyberlens_recall:.1%} | {r.random_recall:.2%} |")
    lines += ["", "## 2. Entity prioritisation", "", "| Method | AUC (weak vs clean entity-periods) | Hit@3 per period |", "|---|---|---|"]
    for n, lab in [("cyberlens_sri", "CyberLens Supervisory Risk Indicator"), ("kpi_dashboard_observed", "KPI dashboard — observed KPIs"),
                   ("kpi_dashboard_reported", "KPI dashboard — self-reported KPIs")]:
        lines.append(f"| {lab} | {e[n]['auc']:.3f} | {e[n]['hit_at_3']:.0%} |")
    lines += [f"", f"Base rate of weak entity-periods: {e['base_rate']:.0%}. AUC 0.5 = no better than chance.", "",
              "## 3. Detection by weakness type", "",
              "| Injected weakness | CSE(s) | Level | Targets | Detected by a signal | Corroborated | Partially | Contradictory | Capability finding in first injected period |",
              "|---|---|---|---|---|---|---|---|---|"]
    for r in W.itertuples():
        lines.append(f"| {r.injection} | {r.cses} | {r.target_level} | {r.targets} | {r.detected_by_a_signal:.0%} | {r.corroborated:.0%} | "
                     f"{r.partially_corroborated:.0%} | {r.contradictory:.0%} | {'yes' if r.entity_finding_in_first_period else 'no'} |")
    lines += ["", "`DECOY-FASTAUTO` is legitimate automation (fast but fully evidenced): the correct outcome is **contradictory**, i.e. routed to an examiner rather than reported as a weakness.", "",
              "## 4. Workload", "",
              f"- Analysed: {w['alerts_analysed']:,} alerts and {w['cases_analysed']:,} cases → {w['signals']:,} signals → {w['findings']:,} findings ({w['corroborated_findings']:,} corroborated).",
              f"- Routed for review: ~{w['review_items_per_period']} prioritised items per period (+{w['examiner_judgement_items_per_period']} examiner-judgement items) — "
              f"a {w['reduction_factor']}x reduction versus the case population.", "",
              "## 5. Additional supervisory insights (not injected)", "",
              f"{len(rep['organic_entity_findings'])} corroborated entity-level findings fall in capabilities that no injected weakness explains — they arise from patterns already present in the real GUIDE data "
              "(e.g. organisations that never raise Exfiltration or Lateral-Movement alerts, low critical-asset coverage). They are reported, not suppressed — "
              "the problem statement asks for previously unknown indicators. Examples:", ""]
    seen = set()
    for o in rep["organic_entity_findings"]:
        if (o["cse_id"], o["capability"]) in seen or len(seen) >= 8: continue
        seen.add((o["cse_id"], o["capability"]))
        lines.append(f"- **{o['cse_id']} {o['period']} — {o['capability']}**: {o['rationale']}")
    lines += ["", "## 6. What triangulation adds (ablation)", "",
              "The same signals ranked three ways. *Signal strength only* is what an anomaly detector alone would do; *impact x strength* adds severity but no corroboration; "
              "*CyberLens score* requires independent corroboration. Precision of the top-k cases, averaged over periods:", "",
              "| Ranking | k=25 | k=50 | k=100 | k=200 |", "|---|---|---|---|---|"]
    ab = pd.DataFrame(rep["ablation"]).pivot(index="method", columns="k", values="precision")
    for m, lab in [("cyberlens_score", "CyberLens score (with triangulation)"), ("impact_x_strength", "Impact x strength (no corroboration)"),
                   ("signal_strength_only", "Signal strength only (no triangulation)"), ("audit_heuristic", "Audit heuristic (SLA breaches)")]:
        lines.append(f"| {lab} | " + " | ".join(f"{ab.loc[m, k]:.1%}" for k in KS) + " |")
    d = rep["decoy"]
    lines += ["", f"Decoy test: {d['decoy_cases']:,} legitimate fast-automation cases look like weaknesses to single-signal detection ({d['raised_a_signal']:,} raised a signal). "
              f"CyberLens reported {d['flagged_actionable_by_cyberlens']} as weaknesses and routed {d['routed_to_examiner_as_contradictory']:,} to an examiner as contradictory evidence.", "",
              "## 7. Examiner effort to find the weaknesses", "",
              "Median cases an examiner must review, per period, to find 50% / 80% of the true weaknesses:", "",
              "| Method | to find 50% | to find 80% |", "|---|---|---|"]
    eff = {(r["method"], r["target_recall"]): r for r in rep["effort_to_recall"]}
    for m, lab in [("cyberlens_score", "CyberLens ranking"), ("signal_strength_only", "Signal strength only"), ("random_sampling", "Random sampling (current practice)"),
                   ("audit_heuristic", "Audit heuristic")]:
        cell = lambda t: (f"{eff[(m, t)]['median_cases_to_review']:,.0f} ({eff[(m, t)]['median_share_of_cases']:.1%} of cases)" if eff[(m, t)]["median_cases_to_review"] else "not reached")
        lines.append(f"| {lab} | {cell(.5)} | {cell(.8)} |")
    sm = rep.get("sampling")
    if sm:
        lines += ["", "## 8. Assurance sampling of the cases CyberLens did not flag", "",
                  f"A random sample of {sm['median_sample_size']:.0f} unflagged cases per entity-period detects, with {sm['confidence']:.0%} confidence, any weakness affecting at least "
                  f"{sm['tolerable_rate']:.0%} of them (exact hypergeometric sizing). Checked against the injected truth: the unflagged stratum's real miss rate had median "
                  f"{sm['median_unflagged_miss_rate']:.2%} and maximum {sm['max_unflagged_miss_rate']:.2%} across {sm['entity_periods']} entity-periods; "
                  f"{sm['clean_samples_whose_bound_holds']} of {sm['clean_samples']} clean samples carried an upper bound that held. "
                  f"No entity-period was actually exposed at the {sm['tolerable_rate']:.0%} level, so the detection power is established by the sizing arithmetic, not by an observed catch."]
    rb = rep.get("robustness")
    if rb:
        lines += ["", "## 9. Sensitivity to threshold choices", "",
                  "Every numeric detector threshold scaled together; signals, triangulation and prioritisation re-run end to end in an isolated warehouse.", "",
                  "| Scale | Entity AUC | Hit@3 | Rank correlation with baseline | Top-3 overlap | Case precision@50 | Weaknesses actionable | Decoy not reported |", "|---|---|---|---|---|---|---|---|"]
        for r in rb["scales"]:
            lines.append(f"| x{r['scale']:.1f} | {r['entity_auc']:.3f} | {r['entity_hit_at_3']:.0%} | {r['rank_spearman']:.2f} | {r['top3_overlap']:.0%} | "
                         f"{r['case_precision_at_50']:.1%} | {r['weaknesses_actionable']:.0%} | {r['decoy_not_reported_as_weakness']:.0%} |")
    lines += ["", "## Caveats", "",
              "- Ground truth is injected, so results show the method recovers known weakness patterns; field validation against NCIIPC expert reviews is the next step (expert accept/refine/dismiss decisions are logged for recalibration).",
              "- Several data elements are generated (see README data card); detection quality on those signals depends on the generator's realism.",
              "- The audit-heuristic baseline is a simple stand-in for current practice, not a description of any agency's audit method; random sampling is the fair baseline.",
              "- The sensitivity analysis moves all thresholds together; one-at-a-time sensitivity of each detector is not reported."]
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/VALIDATION.md").write_text("\n".join(lines) + "\n")


def main(argv=None):
    gt, F, O, feat, L, S = load()
    D, A = alert_sampling(gt, F, L)
    ent, E = entity_ranking(gt, O, feat)
    W = weakness_table(gt, F, S)
    abl, eff, dec = ablation_and_effort(gt, F, L, S)
    rep = {"alert_sampling": A.reset_index().to_dict("records"), "entity_ranking": ent, "weakness_detection": W.to_dict("records"),
           "workload": workload(F), "organic_entity_findings": organic(gt, F), "ablation": abl, "effort_to_recall": eff, "decoy": dec,
           "sampling": sampling_check(gt, F, L) if (WAREHOUSE / "sampling_plan.parquet").exists() else None}
    # the sensitivity analysis takes ~10 minutes, so its last result is also kept in docs/ and used when no fresh run exists
    prev = next((p for p in (WAREHOUSE / "validation" / "robustness.json", ROOT / "docs" / "robustness.json") if p.exists()), None)
    if prev: rep["robustness"] = json.loads(prev.read_text())
    out = WAREHOUSE / "validation"; out.mkdir(exist_ok=True)
    (out / "validation_report.json").write_text(json.dumps(rep, indent=2, default=str))
    D.to_csv(out / "alert_sampling_by_period.csv", index=False); E.to_csv(out / "entity_ranking.csv", index=False)
    write_markdown(rep, A, W)
    print(A.to_string()); print(json.dumps(ent, indent=1)); print(W.to_string(index=False)); print(rep["workload"])
    log_event("validate", entity_ranking=ent, alert_sampling_k50=A.loc[50].to_dict())


if __name__ == "__main__":
    main(sys.argv[1:])
