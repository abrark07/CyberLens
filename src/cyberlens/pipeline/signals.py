"""Pipeline step 3 — Supervisory signal detection (config/signals.yaml).

Two stages (run separately on small machines):
  features : entity-period feature table (observed KPIs, coverage, workload, self-reported KPIs)
  signals  : the 25 signal detectors -> one row per (signal, target, period) with strength in [0,1],
             evidence dimension, capability weights, rendered rationale and evidence payload.

A signal is an observation, not a finding (Anomaly != Finding). Findings are formed in step 4.
usage:  python -m cyberlens.pipeline.signals [--stage features|signals|all]
"""
from __future__ import annotations
import argparse, json, re, sys, time
import numpy as np, pandas as pd
from .common import WAREHOUSE, ROOT, load_yaml, log_event

CAT = load_yaml("signals.yaml")
META = {s["id"]: s for s in CAT["signals"]}
P = {s["id"]: s.get("params", {}) for s in CAT["signals"]}


def scale_params(obj, f, key=""):
    """Multiply every numeric detector threshold by f (used only by the sensitivity analysis, never in normal runs).
    Counts stay whole numbers; proportions are kept inside [0, 1]."""
    if isinstance(obj, dict): return {k: scale_params(v, f, k) for k, v in obj.items()}
    if isinstance(obj, bool) or not isinstance(obj, (int, float)): return obj
    v = obj * f
    if isinstance(obj, int): return max(1, round(v))
    return min(v, .999) if 0 < obj <= 1 and any(w in key for w in ("share", "threshold", "pct")) else v


_SCALE = float(__import__("os").environ.get("CYBERLENS_PARAM_SCALE", "1"))
if _SCALE != 1: P = scale_params(P, _SCALE)
SEV_W = {"low": .25, "medium": .5, "high": .75, "critical": 1.0}
FLOOR = P["EG02"]["floor_minutes"]


# ---------------------------------------------------------------- helpers
def robust_z(x: pd.Series, ref: pd.Series) -> pd.Series:
    med = ref.median(); mad = (ref - med).abs().median() * 1.4826
    mad = mad if mad > 1e-9 else max(ref.std(ddof=0), abs(med) * .05, 1e-6)
    return (x - med) / mad


def peer_ref(df, cse, period, col, sector=None):
    """Reference values for `cse` in `period`: same-sector peers if >=3 others else all other CSEs."""
    others = df[(df.period == period) & (df.cse_id != cse)]
    if sector is not None:
        sec = others[others.sector == sector]
        if len(sec) >= 3: return sec[col].dropna(), "sector"
    return others[col].dropna(), "all_cse"


def emit(rows, sid, target_type, target_id, cse, period, strength, fmt, evidence, **extra):
    m = META[sid]
    rows.append({"signal_id": sid, "signal_name": m["name"], "class": m["class"], "kind": m["kind"], "dimension": m["dimension"],
                 "ps_ref": m["ps_ref"], "target_type": target_type, "target_id": str(target_id), "cse_id": cse, "period": period,
                 "strength": float(np.clip(strength, 0.05, 1.0)), "capabilities": json.dumps(m["capabilities"]),
                 "rationale": fmt, "evidence": json.dumps(evidence, default=str), **extra})


def load(table, cols=None):
    return pd.read_parquet(WAREHOUSE / table, columns=cols)


# ---------------------------------------------------------------- stage A: features
def build_features() -> pd.DataFrame:
    L = load("lifecycle")
    al = load("alerts", ["cse_id", "period", "alert_id", "case_id", "created_at", "acknowledged_at", "asset_id", "category", "log_source", "mitre_techniques", "source_control_id"])
    assets = load("assets"); prof = load("cse_profile"); esc = load("escalations", ["cse_id", "period", "case_id"])
    closed = L[L.has_closure]
    g = L.groupby(["cse_id", "period"]); gc = closed.groupby(["cse_id", "period"])
    F = pd.DataFrame({"n_cases": g.size(), "n_closed": gc.size()})
    F["n_alerts"] = al.groupby(["cse_id", "period"]).size()
    F["share_p1p2"] = g.priority.apply(lambda s: s.isin(["P1", "P2"]).mean())
    F["tp_rate"] = gc.disposition.apply(lambda s: s.eq("true_positive").mean())
    F["fp_rate"] = gc.disposition.apply(lambda s: s.eq("false_positive").mean())
    F["mttr_obs"] = gc.time_to_close_min.median()
    fl = closed[closed.priority.isin(FLOOR)]
    F["fast_close_rate"] = (fl.time_to_close_min < fl.priority.map(FLOOR)).groupby([fl.cse_id, fl.period]).mean()
    F["sla_compliance"] = gc.sla_met.mean()
    near = closed.sla_ratio.between(.9, 1.0); over = (closed.sla_ratio > 1.0) & (closed.sla_ratio <= 1.1)
    F["sla_just_under"] = near.groupby([closed.cse_id, closed.period]).sum()
    F["sla_just_over"] = over.groupby([closed.cse_id, closed.period]).sum()
    F["sla_bunching"] = F.sla_just_under / F.sla_just_over.clip(lower=1)
    e = closed[closed.escalation_expected]
    F["esc_expected_n"] = e.groupby(["cse_id", "period"]).size()
    F["esc_coverage"] = e.has_escalation.groupby([e.cse_id, e.period]).mean()
    hi = L.priority.isin(["P1", "P2"]).groupby([L.cse_id, L.period]).sum()
    F["esc_per_hi"] = esc.groupby(["cse_id", "period"]).size() / hi.clip(lower=1)
    iv = closed[closed.investigation_expected]
    F["inv_missing_rate"] = (~iv.has_investigation).groupby([iv.cse_id, iv.period]).mean()
    F["deep_inv_rate"] = (iv.n_deep_investigative > 0).groupby([iv.cse_id, iv.period]).mean()
    tp = closed[closed.response_expected]
    F["resp_missing_rate"] = (~tp.has_response).groupby([tp.cse_id, tp.period]).mean()
    F["root_cause_rate"] = gc.root_cause_recorded.apply(lambda s: s.astype(float).mean())
    F["reopen_rate"] = g.reopen_count.apply(lambda s: (s > 0).mean())
    F["events_per_case"] = g.n_events.mean()
    al["ack_min"] = (al.acknowledged_at - al.created_at).dt.total_seconds() / 60
    F["mttd_obs"] = al.groupby(["cse_id", "period"]).ack_min.median()
    F["unacked_share"] = al.acknowledged_at.isna().groupby([al.cse_id, al.period]).mean()
    mon = assets[assets.declared_monitored.astype(bool)]
    F["n_monitored_assets"] = mon.groupby(["cse_id", "period"]).size()
    F["alerts_per_asset"] = F.n_alerts / F.n_monitored_assets
    # critical-asset coverage (observed) — same definition the CSE is asked to self-report
    crit = mon[mon.criticality >= 3][["cse_id", "period", "asset_id", "environment"]]
    seen = al[["cse_id", "period", "asset_id"]].drop_duplicates().assign(seen=True)
    crit = crit.merge(seen, on=["cse_id", "period", "asset_id"], how="left"); crit["seen"] = crit.seen.fillna(False).astype(bool)
    F["crit_coverage"] = crit.groupby(["cse_id", "period"]).seen.mean()
    for env in ["ot", "it", "cloud"]:
        c = crit[crit.environment == env]
        F[f"crit_coverage_{env}"] = c.groupby(["cse_id", "period"]).seen.mean()
    an = L.groupby(["cse_id", "period"]).assignee_id.nunique()
    F["cases_per_analyst_day"] = F.n_cases / an / 30
    F["categories"] = al.groupby(["cse_id", "period"]).category.apply(lambda s: "|".join(sorted(s.dropna().unique())))
    F["log_sources"] = al.groupby(["cse_id", "period"]).log_source.apply(lambda s: "|".join(sorted(s.dropna().unique())))
    F = F.reset_index().merge(prof.drop(columns=["ot_environment"]), on=["cse_id", "period"], how="left")
    F["esc_rate_obs"] = F.esc_per_hi
    F["sla_obs"] = F.sla_compliance
    F["cov_obs"] = F.crit_coverage
    return F


# ---------------------------------------------------------------- stage B: signals
def case_signals(L, F, rows):
    closed = L[L.has_closure].copy()
    sector = F.set_index("cse_id").sector.to_dict()
    closed["sector"] = closed.cse_id.map(sector)
    # EG01 acknowledged but not investigated
    x = closed[closed.has_ack & (closed.n_investigative == 0) & closed.severity.isin(["medium", "high", "critical"])]
    for r in x.itertuples():
        emit(rows, "EG01", "case", r.case_id, r.cse_id, r.period, SEV_W[r.severity],
             f"{r.case_id} ({r.priority}) was acknowledged and closed with no recorded investigative step.",
             {"action_path": r.action_path, "closed_by": r.closed_by, "time_to_close_min": round(r.time_to_close_min, 1)})
    # EG02 closed unusually quickly: below max(floor, p5 of *other* CSEs for same priority in period)
    fl = closed[closed.priority.isin(FLOOR)]
    p5 = {(per, pr): grp for (per, pr), grp in fl.groupby(["period", "priority"])}
    thr = {}
    for (cse, per, pr) in fl[["cse_id", "period", "priority"]].drop_duplicates().itertuples(index=False):
        grp = p5[(per, pr)]; ref = grp[grp.cse_id != cse].time_to_close_min
        thr[(cse, per, pr)] = (max(FLOOR[pr], float(ref.quantile(.05))), float(ref.quantile(.05)))
    t = fl.apply(lambda r: thr[(r.cse_id, r.period, r.priority)][0], axis=1)
    x = fl[fl.time_to_close_min < t].assign(thr=t)
    for r in x.itertuples():
        p5v = thr[(r.cse_id, r.period, r.priority)][1]
        emit(rows, "EG02", "case", r.case_id, r.cse_id, r.period, (1 - r.time_to_close_min / r.thr) * SEV_W[r.severity] + .25,
             f"{r.case_id} ({r.priority}, {r.category}) closed in {r.time_to_close_min:.1f} min; threshold {r.thr:.0f} min (peer 5th percentile {p5v:.0f} min).",
             {"time_to_close_min": round(r.time_to_close_min, 2), "threshold_min": round(r.thr, 1), "n_investigative": r.n_investigative,
              "automated": bool(r.automated), "closed_by": r.closed_by})
    # EG03 critical closed without escalation
    x = closed[closed.escalation_expected & ~closed.has_escalation]
    for r in x.itertuples():
        crit = 0 if pd.isna(r.max_asset_criticality) else int(r.max_asset_criticality)
        emit(rows, "EG03", "case", r.case_id, r.cse_id, r.period, .5 + .5 * (r.priority == "P1") * .6 + .1 * bool(r.any_cii) + .05 * crit,
             f"{r.case_id} ({r.priority}) affected {r.primary_asset} (criticality {crit}{', CII' if r.any_cii else ''}) and was closed as {r.disposition} with no escalation record.",
             {"disposition": r.disposition, "primary_asset": r.primary_asset, "any_cii": bool(r.any_cii)})
    # EG10 escalation without response / acknowledgement
    lim = P["EG10"]["ack_limit_min"]
    x = L[L.has_escalation & (L.escalation_unacked | (L.escalation_ack_min > L.priority.map(lim).fillna(1e9)))]
    for r in x.itertuples():
        why = "no acknowledgement by the receiving party" if r.escalation_unacked else f"acknowledgement only after {r.escalation_ack_min:.0f} min (limit {lim.get(r.priority)} min)"
        emit(rows, "EG10", "case", r.case_id, r.cse_id, r.period, .9 if r.escalation_unacked else .6,
             f"{r.case_id} was escalated to {r.escalated_to} but had {why}.", {"escalated_to": r.escalated_to, "reason": why,
             "escalation_ack_min": None if pd.isna(r.escalation_ack_min) else round(r.escalation_ack_min, 1)})
    # EG11 true positive without remediation
    x = closed[closed.response_expected & ~closed.has_response]
    for r in x.itertuples():
        emit(rows, "EG11", "case", r.case_id, r.cse_id, r.period, .3 + .5 * SEV_W[r.severity],
             f"{r.case_id} was confirmed a true positive but shows no containment or remediation.", {"severity": r.severity, "action_path": r.action_path})
    # NS03 missing investigation records
    x = closed[closed.disposition.isin(["true_positive", "benign_positive"]) & (closed.n_events == 0)]
    for r in x.itertuples():
        emit(rows, "NS03", "case", r.case_id, r.cse_id, r.period, .7, f"{r.case_id} is closed as {r.disposition} with no investigation workflow record.", {})


def analyst_signals(L, rows):
    ev = load("investigation_events", ["cse_id", "period", "case_id", "actor_id", "action", "note_text"])
    notes = ev[ev.action.eq("add_note") & ev.note_text.notna()].merge(L[["case_id", "assignee_id", "category", "detector_id"]], on="case_id")
    # EG04 template-driven notes: normalise away identifiers/numbers, measure diversity per analyst
    notes["norm"] = notes.note_text.str.replace(r"\S*\d\S*", "#", regex=True).str.replace(r"\s+", " ", regex=True).str.lower()
    for g, grp in notes.groupby(["cse_id", "period", "assignee_id"]):
        n = len(grp)
        if n < P["EG04"]["min_cases"]: continue
        div = grp.norm.nunique() / n; cats = grp.category.nunique()
        if div < .2 and cats >= 2:
            top = grp.norm.value_counts().head(3)
            emit(rows, "EG04", "analyst", g[2], g[0], g[1], 1 - div / .2 * .5,
                 f"{g[2]} wrote {n} case notes across {cats} unrelated alert categories using only {grp.norm.nunique()} distinct texts (diversity {div:.0%}).",
                 {"n_notes": n, "distinct": int(grp.norm.nunique()), "top_notes": top.index.tolist(), "categories": cats})
    # EG09 bulk closure: >= n closures by one actor within window with identical disposition+close_code
    c = L[L.has_closure].sort_values("closed_at")
    n, w = P["EG09"]["n"], pd.Timedelta(minutes=P["EG09"]["window_min"])
    for (cse, per, actor, disp_, code), grp in c.groupby(["cse_id", "period", "closed_by", "disposition", "close_code"]):
        if len(grp) < n: continue
        t = grp.closed_at.values
        cnt = np.searchsorted(t, t + w.to_timedelta64(), side="right") - np.arange(len(t))
        i = int(cnt.argmax())
        if cnt[i] >= n:
            emit(rows, "EG09", "analyst", actor, cse, per, min(1, cnt[i] / (2 * n)) + .3,
                 f"{actor} closed {cnt[i]} cases within {P['EG09']['window_min']} minutes, all as {disp_}.",
                 {"n_cases": int(cnt[i]), "window_start": str(pd.Timestamp(t[i])), "disposition": disp_, "case_ids": grp.case_id.iloc[i:i + int(cnt[i])].tolist()[:25]})
    # AN02 analyst behaviour outliers (unsupervised)
    from sklearn.ensemble import IsolationForest
    c = L[L.has_closure]
    A = c.groupby(["cse_id", "period", "assignee_id"]).agg(n=("case_id", "size"), med_ttc=("time_to_close_min", "median"),
        fp_rate=("disposition", lambda s: s.eq("false_positive").mean()), inv_per_case=("n_investigative", "mean"),
        deep_rate=("n_deep_investigative", lambda s: (s > 0).mean()), rc_rate=("root_cause_recorded", lambda s: s.astype(float).mean()))
    nd = notes.groupby(["cse_id", "period", "assignee_id"]).norm.agg(lambda s: s.nunique() / len(s)).rename("note_div")
    A = A.join(nd).fillna({"note_div": 1}).reset_index()
    A = A[A.n >= 20]
    feats = ["med_ttc", "fp_rate", "inv_per_case", "deep_rate", "rc_rate", "note_div"]
    Z = A.groupby("cse_id")[feats].transform(lambda s: robust_z(s, s)).fillna(0).clip(-10, 10)   # relative to colleagues
    A["log_ttc"] = np.log1p(A.med_ttc)
    iso = IsolationForest(n_estimators=200, contamination=.02, random_state=0).fit(Z)
    A["score"] = -iso.score_samples(Z); A["flag"] = iso.predict(Z) == -1
    for i, r in A[A.flag].iterrows():
        top = Z.loc[i].abs().sort_values(ascending=False).head(3)
        drivers = ", ".join(f"{k} {'high' if Z.loc[i, k] > 0 else 'low'} (z={Z.loc[i, k]:+.1f})" for k in top.index)
        emit(rows, "AN02", "analyst", r.assignee_id, r.cse_id, r.period, min(1, (r.score - .5) * 4 + .3),
             f"{r.assignee_id} deviates from colleagues at {r.cse_id}: {drivers}.", {"features": {k: round(float(r[k]), 3) for k in feats}, "n_cases": int(r.n)})


def asset_control_signals(L, F, rows):
    assets = load("assets"); al = load("alerts", ["cse_id", "period", "asset_id", "detector_id", "case_id", "created_at", "source_control_id", "acknowledged_at"])
    controls = load("controls")
    # EG05 repeated alerts, same detector & asset, cases closed without root cause or remediation (TP/undetermined)
    ca = al.merge(L[["case_id", "disposition", "root_cause_recorded", "has_response", "has_closure"]], on="case_id")
    ca = ca.drop_duplicates(["cse_id", "period", "asset_id", "detector_id", "case_id"])
    bare = ~ca.root_cause_recorded.fillna(False).astype(bool) & ~ca.has_response.astype(bool)
    ca["closed_unresolved"] = bare & ca.has_closure & ca.disposition.isin(["true_positive", "undetermined"])
    ca["unresolved"] = ca.closed_unresolved | (bare & ~ca.has_closure)          # open repeats with nothing done yet count too
    grp = ca.groupby(["cse_id", "period", "asset_id", "detector_id"]).agg(total=("case_id", "size"), n=("unresolved", "sum"),
            n_closed=("closed_unresolved", "sum"), first=("created_at", "min"), last=("created_at", "max"))
    k, share = P["EG05"]["k"], P["EG05"]["unresolved_share"]
    for (cse, per, asset, det), r in grp[(grp.n >= k) & (grp.n_closed >= 1) & (grp.n / grp.total >= share)].iterrows():
        emit(rows, "EG05", "asset", asset, cse, per, min(1, .4 + .1 * r.n),
             f"{asset} triggered detector {det} in {int(r.total)} cases over {(r['last'] - r['first']).days + 1} days; {int(r.n)} of them recorded neither a root cause nor remediation.",
             {"detector_id": det, "n_cases": int(r.total), "n_unresolved": int(r.n)})
    # EG06 control declared active but not monitored (peer-relative: only control types that alert at >=50% of peers)
    seen = al.groupby(["cse_id", "period", "source_control_id"]).agg(n=("asset_id", "size"), unacked=("acknowledged_at", lambda s: s.isna().mean()),
                                                                    uncased=("case_id", lambda s: s.isna().mean())).reset_index()
    ctl = controls[controls.declared_status.eq("active")].merge(seen, left_on=["cse_id", "period", "control_id"],
                                                               right_on=["cse_id", "period", "source_control_id"], how="left")
    ctl["n"] = ctl.n.fillna(0)
    alerting_share = ctl.assign(a=ctl.n > 0).groupby(["period", "control_type"]).a.mean()
    ctl["unh"] = np.maximum(ctl.unacked.fillna(0), ctl.uncased.fillna(0))
    # peer baseline of the unhandled share per period and control type (other entities' controls of the same type that alerted)
    pb = {(per, ct): g for (per, ct), g in ctl[ctl.n >= P["EG06"]["min_alerts"]].groupby(["period", "control_type"])}
    for r in ctl.itertuples():
        unh = r.unh
        if r.n == 0 and alerting_share.get((r.period, r.control_type), 0) >= .5:
            emit(rows, "EG06", "control", r.control_id, r.cse_id, r.period, .7,
                 f"{r.control_type} is declared active but produced no alerts this period, unlike most peers.", {"alerts": 0})
            continue
        if r.n <= 0: continue
        absolute = unh > P["EG06"]["unhandled_share"]
        # peer-relative: a smaller share is still a finding when comparable controls elsewhere handle (almost) all of theirs,
        # so a control that is only half-ignored is not hidden by a fixed 50% cut-off
        relative, med = False, float("nan")
        g = pb.get((r.period, r.control_type))
        if g is not None and r.n >= P["EG06"]["min_alerts"]:
            ref = g[g.cse_id != r.cse_id].unh
            if len(ref) >= 3:
                med = float(ref.median()); scale = max(float((ref - med).abs().median() * 1.4826), P["EG06"]["scale_floor"])
                relative = unh >= med + P["EG06"]["peer_excess"] and (unh - med) / scale > P["EG06"]["peer_z"]
        if absolute or relative:
            emit(rows, "EG06", "control", r.control_id, r.cse_id, r.period, .5 + .5 * unh,
                 f"{r.control_type} is declared active but {unh:.0%} of its {int(r.n)} alerts were never acknowledged or triaged"
                 + ("" if not relative or np.isnan(med) else f" (comparable controls at peers: {med:.0%})") + ".",
                 {"alerts": int(r.n), "unhandled_share": round(unh, 3), "peer_median": None if np.isnan(med) else round(med, 3)})
    # NS01 silent critical assets — Poisson expectation from peers' rate for same asset type, over consecutive silent periods
    mon = assets[assets.declared_monitored.astype(bool) & (assets.criticality >= 3)]
    cnt = al.groupby(["cse_id", "period", "asset_id"]).size().rename("n").reset_index()
    A = assets.merge(cnt, on=["cse_id", "period", "asset_id"], how="left").fillna({"n": 0})
    rate = A.groupby(["cse_id", "asset_type", "criticality"]).n.mean().rename("rate").reset_index()
    periods = sorted(A.period.unique())
    M = mon.merge(cnt, on=["cse_id", "period", "asset_id"], how="left").fillna({"n": 0}).sort_values("period")
    M["silent"] = M.n == 0
    M["run"] = M.groupby(["cse_id", "asset_id"]).silent.transform(lambda s: s.groupby((~s).cumsum()).cumsum())
    alpha, nmin = P["NS01"]["alpha"], P["NS01"]["n_periods"]
    lam_cache = {}
    for r in M[M.silent & (M.run >= nmin)].itertuples():
        key = (r.cse_id, r.asset_type, r.criticality)
        if key not in lam_cache:
            ref = rate[(rate.cse_id != r.cse_id) & (rate.asset_type == r.asset_type) & (rate.criticality == r.criticality)].rate
            lam_cache[key] = float(ref.mean()) if len(ref) else np.nan
        lam = lam_cache[key]
        if np.isnan(lam): continue
        p = np.exp(-lam * r.run)
        if p < alpha:
            emit(rows, "NS01", "asset", r.asset_id, r.cse_id, r.period, min(1, -np.log10(p) / 6),
                 f"{r.asset_id} ({r.asset_type}, {r.environment}, criticality {r.criticality}, declared monitored) produced no alerts for {r.run} consecutive periods; comparable peer assets average {lam:.1f} per period (p={p:.1e}).",
                 {"asset_type": r.asset_type, "environment": r.environment, "silent_periods": int(r.run), "peer_rate": round(lam, 2), "p_value": p})


def entity_signals(F, L, rows):
    al = load("alerts", ["cse_id", "period", "created_at", "category", "mitre_techniques"])
    tac = pd.concat([pd.read_csv(ROOT / f"data/reference/attack_{d}_techniques.csv") for d in ["enterprise", "ics"]])
    t2t = dict(zip(tac.technique_id, tac.tactics))
    for r in F.itertuples():
        cse, per, sec = r.cse_id, r.period, r.sector
        # EG07 SLA bunching / gaming
        if r.sla_just_under >= 20 and r.sla_bunching > P["EG07"]["bunching_ratio"]:
            ref, basis = peer_ref(F, cse, per, "sla_bunching")
            emit(rows, "EG07", "entity", cse, cse, per, min(1, r.sla_bunching / 10 + .2),
                 f"{int(r.sla_just_under)} closures at {cse} fall in the last 10% before the SLA deadline vs {int(r.sla_just_over)} just after it ({r.sla_bunching:.1f}x; peer median {ref.median():.1f}x).",
                 {"just_under": int(r.sla_just_under), "just_over": int(r.sla_just_over), "ratio": round(r.sla_bunching, 2), "peer_median": round(ref.median(), 2)})
        # EG08 self-reported KPIs contradicted by evidence
        gaps = {}
        for kpi, rep, obs in [("MTTD (min)", r.reported_mttd_min, r.mttd_obs), ("MTTR (min)", r.reported_mttr_min, r.mttr_obs),
                              ("escalation rate", r.reported_escalation_rate, r.esc_rate_obs), ("SLA compliance", r.reported_sla_compliance, r.sla_obs),
                              ("critical-asset coverage", r.reported_coverage_pct, r.cov_obs)]:
            if pd.notna(rep) and pd.notna(obs) and obs > 0:
                gap = abs(rep - obs) / obs
                if gap > P["EG08"]["tolerance"]: gaps[kpi] = (rep, obs, gap)
        if gaps:
            worst = max(gaps, key=lambda k: gaps[k][2]); rep, obs, gap = gaps[worst]
            emit(rows, "EG08", "entity", cse, cse, per, min(1, .4 + gap / 2) + .1 * (len(gaps) - 1),
                 f"{cse} reports {worst} = {rep:.3g}; submitted records show {obs:.3g} ({gap:.0%} gap)" + (f"; {len(gaps) - 1} other KPI(s) also inconsistent." if len(gaps) > 1 else "."),
                 {k: {"reported": round(v[0], 3), "observed": round(v[1], 3), "gap": round(v[2], 3)} for k, v in gaps.items()})
        # NS02 absent alert categories / ATT&CK tactics present at >= peer_share of other CSEs
        mine = set(r.categories.split("|")) if isinstance(r.categories, str) else set()
        others = F[(F.period == per) & (F.cse_id != cse)].categories.dropna().str.split("|")
        share = pd.Series([c for s in others for c in s]).value_counts() / len(others)
        missing = [c for c, sh in share.items() if sh >= P["NS02"]["peer_share"] and c not in mine]
        if missing:
            emit(rows, "NS02", "entity", cse, cse, per, min(1, .5 + .2 * len(missing)),
                 f"No {', '.join(missing)} alerts at {cse}; " + "; ".join(f"{c}: {share[c] * len(others):.0f} of {len(others)} peers" for c in missing) + ".",
                 {"missing_categories": missing, "peer_share": {c: round(float(share[c]), 2) for c in missing}})
        # NS04 missing escalation activity (expected-normalised, vs peers)
        if pd.notna(r.esc_coverage) and r.esc_expected_n >= 10:
            ref, basis = peer_ref(F, cse, per, "esc_coverage")
            z = float(robust_z(pd.Series([r.esc_coverage]), ref).iloc[0])
            if z < -3:
                emit(rows, "NS04", "entity", cse, cse, per, min(1, .4 + abs(z) / 15),
                     f"{cse} escalated {r.esc_coverage:.0%} of {int(r.esc_expected_n)} cases where escalation was expected; peer median {ref.median():.0%} (z={z:.1f}, {basis}).",
                     {"esc_coverage": round(r.esc_coverage, 3), "expected_cases": int(r.esc_expected_n), "peer_median": round(ref.median(), 3), "z": round(z, 2)})
        # NS05 unexpectedly low activity vs own trailing median, not mirrored by peers
        hist = F[(F.cse_id == cse) & (F.period < per)].sort_values("period")
        if len(hist) >= 2:
            base = hist.alerts_per_asset.median(); drop = 1 - r.alerts_per_asset / base
            ph = F[(F.cse_id != cse) & (F.period < per)].groupby("cse_id").alerts_per_asset.median()
            pc = F[(F.cse_id != cse) & (F.period == per)].set_index("cse_id").alerts_per_asset
            peer_change = float((pc / ph - 1).median())
            if drop > P["NS05"]["drop_pct"] and peer_change > -.2:
                emit(rows, "NS05", "entity", cse, cse, per, min(1, drop),
                     f"{cse} alert volume per monitored asset fell {drop:.0%} vs its trailing median; peers changed {peer_change:+.0%}.",
                     {"alerts_per_asset": round(r.alerts_per_asset, 3), "trailing_median": round(base, 3), "peer_change": round(peer_change, 3)})
        # NS06 monitoring blind spot by environment (critical-asset coverage vs peers with that environment)
        for env in ["ot", "it", "cloud"]:
            v = getattr(r, f"crit_coverage_{env}")
            if pd.isna(v): continue
            ref, basis = peer_ref(F, cse, per, f"crit_coverage_{env}")
            if len(ref) < 3: continue
            z = float(robust_z(pd.Series([v]), ref).iloc[0])
            if z < -P["NS06"]["z_threshold"]:
                emit(rows, "NS06", "entity", cse, cse, per, min(1, .4 + abs(z) / 15),
                     f"Only {v:.0%} of {cse}'s critical {env.upper()} assets produced any alert; peers with {env.upper()} estates median {ref.median():.0%} (z={z:.1f}).",
                     {"environment": env, "coverage": round(v, 3), "peer_median": round(ref.median(), 3), "z": round(z, 2)})
    # NS07 temporal collection gaps — longest zero-alert run vs entity's own hour-of-day rates
    alpha = P["NS07"]["alpha"]
    for (cse, per), grp in al.groupby(["cse_id", "period"]):
        p0 = pd.Timestamp(per + "-01"); p1 = p0 + pd.offsets.MonthEnd(0) + pd.Timedelta(days=1)
        hours = pd.date_range(p0, p1, freq="h", inclusive="left")
        cnt = grp.created_at.dt.floor("h").value_counts().reindex(hours, fill_value=0)
        hist = al[(al.cse_id == cse)]
        lam_hod = hist.created_at.dt.hour.value_counts().reindex(range(24), fill_value=0) / (hist.period.nunique() * 30)
        zero = (cnt.values == 0)
        best, run_start, cur, cur_start = 0, None, 0, None
        for i, z in enumerate(zero):
            if z:
                if cur == 0: cur_start = i
                cur += 1
                if cur > best: best, run_start = cur, cur_start
            else: cur = 0
        if best == 0: continue
        run_hours = hours[run_start:run_start + best]
        expected = float(lam_hod.reindex(run_hours.hour).sum())
        p = np.exp(-expected)
        if p < alpha:
            emit(rows, "NS07", "entity", cse, cse, per, min(1, -np.log10(max(p, 1e-300)) / 20 + .3),
                 f"{cse} had a {best}h period with no alerts at all ({run_hours[0]:%d %b %H:%M} – {run_hours[-1]:%d %b %H:%M}); ~{expected:.0f} expected from its own hourly pattern.",
                 {"gap_hours": int(best), "start": str(run_hours[0]), "expected_alerts": round(expected, 1), "p_value": p})
    # EG12 inconsistent triage of identical alerts (same detector, contradicting TP/FP by different analysts)
    c = L[L.has_closure & L.disposition.isin(["true_positive", "false_positive"])]
    for (cse, per), grp in c.groupby(["cse_id", "period"]):
        d = grp.groupby("detector_id").agg(tp=("disposition", lambda s: s.eq("true_positive").sum()), fp=("disposition", lambda s: s.eq("false_positive").sum()),
                                            an=("closed_by", "nunique"))
        d = d[(d.tp + d.fp) >= 10]
        conflict = d[(d.tp > 0) & (d.fp > 0) & (d.an > 1)]
        rate = (conflict[["tp", "fp"]].min(axis=1).sum() / max(1, (d.tp + d.fp).sum())) if len(d) else 0
        if rate > P["EG12"]["conflict_rate"]:
            emit(rows, "EG12", "entity", cse, cse, per, min(1, rate + .3),
                 f"{len(conflict)} detectors at {cse} had the same alerts closed as both true and false positive by different analysts ({rate:.0%} conflicting).",
                 {"conflict_rate": round(rate, 3), "detectors": conflict.index.tolist()[:10]})


def peer_and_anomaly_signals(F, rows):
    from sklearn.ensemble import IsolationForest
    kpis = ["fast_close_rate", "sla_compliance", "esc_coverage", "inv_missing_rate", "resp_missing_rate", "crit_coverage",
            "mttd_obs", "mttr_obs", "alerts_per_asset", "fp_rate", "root_cause_rate", "deep_inv_rate", "unacked_share", "sla_bunching"]
    # PD01 peer deviation per KPI
    for r in F.itertuples():
        devs = {}
        for k in kpis:
            v = getattr(r, k)
            if pd.isna(v): continue
            ref, basis = peer_ref(F, r.cse_id, r.period, k)
            z = float(robust_z(pd.Series([v]), ref).iloc[0])
            if abs(z) > 3: devs[k] = (v, float(ref.median()), z, basis)
        for k, (v, med, z, basis) in devs.items():
            emit(rows, "PD01", "entity", r.cse_id, r.cse_id, r.period, min(1, .3 + (abs(z) - 3) / 10),
                 f"{r.cse_id}'s {k} is {v:.3g} vs peer median {med:.3g} ({z:+.1f} robust z, {basis} baseline).",
                 {"kpi": k, "value": round(v, 4), "peer_median": round(med, 4), "z": round(z, 2), "baseline": basis}, kpi=k)
    # AN01 entity-period multivariate outlier
    X = F[kpis].copy(); X = X.fillna(X.median())
    Z = X.apply(lambda s: robust_z(s, s)).clip(-10, 10)
    iso = IsolationForest(n_estimators=300, contamination=.08, random_state=0).fit(Z)
    sc = -iso.score_samples(Z); flag = iso.predict(Z) == -1
    for i in np.flatnonzero(flag):
        r = F.iloc[i]; top = Z.iloc[i].abs().sort_values(ascending=False).head(3)
        drivers = ", ".join(f"{k} ({Z.iloc[i][k]:+.1f})" for k in top.index)
        emit(rows, "AN01", "entity", r.cse_id, r.cse_id, r.period, min(1, (sc[i] - .45) * 4 + .3),
             f"{r.cse_id} is a multivariate outlier in {r.period}; main drivers: {drivers}.",
             {"anomaly_score": round(float(sc[i]), 3), "drivers": {k: round(float(Z.iloc[i][k]), 2) for k in top.index}})
    # AN03 trend break: best single split (regime change) + single-period spikes
    for cse, grp in F.sort_values("period").groupby("cse_id"):
        for k in ["n_alerts", "fp_rate", "mttr_obs", "esc_coverage", "fast_close_rate", "alerts_per_asset"]:
            s_ = grp.set_index("period")[k].dropna()
            if len(s_) < 4: continue
            v = s_.to_numpy(); per = s_.index.tolist(); best = None
            for i in range(2, len(v) - 1):              # regime change: >=2 periods each side
                a_, b_ = v[:i], v[i:]
                spread = np.median(np.abs(np.r_[a_ - np.median(a_), b_ - np.median(b_)])) * 1.4826
                spread = max(spread, abs(np.median(a_)) * .02, 1e-9)
                eff = (np.median(b_) - np.median(a_)) / spread; rel = abs(np.median(b_) - np.median(a_)) / max(abs(np.median(a_)), 1e-9)
                if abs(eff) > 5 and rel > .3 and (best is None or abs(eff) > abs(best[1])): best = (i, eff, np.median(a_), np.median(b_))
            if best:
                i, eff, before, after = best
                for j in range(i, len(v)):              # flag every period of the new regime (persistence visible downstream)
                    emit(rows, "AN03", "entity", cse, cse, per[j], min(1, .3 + abs(eff) / 30),
                         f"{k} at {cse} shifted from {before:.3g} to {after:.3g} starting {per[i]} (effect {eff:+.1f}).",
                         {"kpi": k, "change_period": per[i], "before": round(float(before), 4), "after": round(float(after), 4), "effect": round(float(eff), 2)}, kpi=k)
                continue
            for j in range(len(v)):                     # one-off spike / drop
                rest = np.delete(v, j); med = np.median(rest); mad = max(np.median(np.abs(rest - med)) * 1.4826, abs(med) * .02, 1e-9)
                z = (v[j] - med) / mad
                if abs(z) > 6 and abs(v[j] - med) / max(abs(med), 1e-9) > .4:
                    emit(rows, "AN03", "entity", cse, cse, per[j], min(1, .3 + abs(z) / 30),
                         f"{k} at {cse} was {v[j]:.3g} in {per[j]} against a typical {med:.3g} ({z:+.1f} robust z) — a one-period break.",
                         {"kpi": k, "value": round(float(v[j]), 4), "typical": round(float(med), 4), "z": round(float(z), 2)}, kpi=k)
    # AN04 workload inconsistent with activity
    for r in F.itertuples():
        for k in ["cases_per_analyst_day", "events_per_case"]:
            ref, basis = peer_ref(F, r.cse_id, r.period, k)
            z = float(robust_z(pd.Series([getattr(r, k)]), ref).iloc[0])
            if abs(z) > 3:
                emit(rows, "AN04", "entity", r.cse_id, r.cse_id, r.period, min(1, .3 + (abs(z) - 3) / 10),
                     f"{r.cse_id} {k.replace('_', ' ')} = {getattr(r, k):.2f}; peer median {ref.median():.2f} (z={z:+.1f}).",
                     {"kpi": k, "value": round(getattr(r, k), 3), "peer_median": round(ref.median(), 3), "z": round(z, 2)}, kpi=k)
    # DQ01 data quality (gates confidence)
    dq = pd.read_parquet(WAREHOUSE / "dq_score")
    for r in dq[dq.dq_score < .95].itertuples():
        emit(rows, "DQ01", "entity", r.cse_id, r.cse_id, r.period, 1 - r.dq_score,
             f"{r.cse_id} {r.period} submission scored {r.dq_score:.2f} on data-quality checks ({r.n_errors} errors).", {"dq_score": r.dq_score})


class BudgetExhausted(Exception):
    pass


def run_signals(budget: float = 1e9) -> pd.DataFrame:
    """Runs the five detector families. Each family's rows are cached in <warehouse>/_signal_parts so a time-boxed run
    (small machines whose shell kills long jobs) can be resumed: re-run until it completes."""
    F = pd.read_parquet(WAREHOUSE / "features.parquet"); L = load("lifecycle")
    parts = WAREHOUSE / "_signal_parts"; parts.mkdir(exist_ok=True)
    import os
    stamp = max((WAREHOUSE / "features.parquet").stat().st_mtime, max(f.stat().st_mtime for f in (WAREHOUSE / "lifecycle").glob("*.parquet")),
                (ROOT / "config/signals.yaml").stat().st_mtime, os.path.getmtime(__file__))      # any change to data, thresholds or code invalidates the cache
    rows: list = []; t = {}; t_start = time.time()
    for name, fn, args in [("case", case_signals, (L, F)), ("analyst", analyst_signals, (L,)), ("asset/control", asset_control_signals, (L, F)),
                           ("entity", entity_signals, (F, L)), ("peer/anomaly", peer_and_anomaly_signals, (F,))]:
        cache = parts / (name.replace("/", "_") + ".pkl")
        if cache.exists() and cache.stat().st_mtime > stamp:
            part = pd.read_pickle(cache); rows.extend(part); t[name] = (len(part), "cached"); continue
        if time.time() - t_start > budget: raise BudgetExhausted(name)
        t0 = time.time(); part: list = []; fn(*args, part); pd.to_pickle(part, cache)
        rows.extend(part); t[name] = (len(part), round(time.time() - t0, 1))
    S = pd.DataFrame(rows)
    S.insert(0, "signal_uid", [f"SIG-{i:07d}" for i in range(len(S))])
    print("signals by family (n, seconds):", t)
    return S


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--stage", default="all", choices=["features", "signals", "all"])
    ap.add_argument("--budget", type=float, default=1e9, help="seconds; on small machines the signal stage stops between families and is resumed by re-running"); a = ap.parse_args(argv)
    if a.stage in ("features", "all"):
        F = build_features(); F.to_parquet(WAREHOUSE / "features.parquet", index=False); print("features", F.shape)
    if a.stage in ("signals", "all"):
        try: S = run_signals(a.budget)
        except BudgetExhausted as e: print(f"budget exhausted before family '{e}' - re-run to continue"); return
        S.to_parquet(WAREHOUSE / "signals.parquet", index=False)
        print(S.groupby("signal_id").agg(n=("signal_uid", "size"), cses=("cse_id", "nunique")).T.to_string())
        log_event("signals", n=len(S), by_signal=S.signal_id.value_counts().to_dict())


if __name__ == "__main__":
    main(sys.argv[1:])
