"""Counterfactual guidance for a finding: what would clear it, what would strengthen it, and what each piece of evidence is worth.

Deterministic and rule-based on purpose (no model, no generated text): every statement follows from the triangulation rules in
config/signals.yaml and the scoring formula in pipeline/prioritise.py, so an examiner can check it and an auditor can reproduce it.
"""
from __future__ import annotations
import numpy as np
from ..pipeline.prioritise import CORR
from ..pipeline.triangulate import DQ_MIN

DIM_LABEL = {"process": "workflow evidence", "lifecycle": "lifecycle timing", "peer": "peer comparison", "temporal": "persistence over time",
             "coverage": "coverage", "declared": "declared vs observed", "data_quality": "data quality"}

# what an examiner should look for to look at the dimension at all (used for dimensions with no support yet)
LOOK_FOR = {
    "process": "Open the cited records and check the investigation events and notes for missing, repeated or boilerplate work.",
    "lifecycle": "Compare the stage timings (acknowledge, investigate, escalate, respond, close) with what this alert class normally takes at peers.",
    "peer": "Compare this entity's figure with sector peers of the same size; a normal value would weaken the concern.",
    "temporal": "Check whether the same concern appeared in earlier periods; a one-off is weaker than a persistent pattern.",
    "coverage": "Compare the assets, log sources and alert categories expected for this estate with what actually reported.",
    "declared": "Compare the entity's declared KPIs or control status with the figures recomputed from its own records.",
}

# for each signal: the record that would contradict it
FALSIFIER = {
    "EG01": "An investigation event (triage, enrichment, scoping or log query) between acknowledgement and closure.",
    "EG02": "Evidence the case was fully worked (a complete workflow), or that peers close this alert class as quickly.",
    "EG03": "An escalation record for the case, or a documented rule that this alert class is not escalated.",
    "EG04": "Case notes whose wording varies with the case, or a documented standard note for this alert class.",
    "EG05": "A recorded root cause or remediation on the asset after the earlier alerts.",
    "EG06": "Alerts or tuning activity from the control's data source in the period, showing it is monitored.",
    "EG07": "Closure times spread across the SLA window instead of bunching just inside it.",
    "EG08": "KPIs recomputed from the submitted records matching the reported figures within tolerance.",
    "EG09": "Per-case investigation evidence for each bulk-closed case, or an approved bulk-closure justification.",
    "EG10": "A response action (containment, remediation, ticket) recorded for the escalated cases.",
    "EG11": "A remediation or response record for the true-positive cases.",
    "EG12": "A documented reason (different context, different asset class) why identical alerts were triaged differently.",
    "NS01": "Alerts from the asset, or a record that it is decommissioned or in maintenance.",
    "NS02": "Evidence the estate cannot generate that alert category, or peers with the same estate also not raising it.",
    "NS03": "Investigation records for the cases that lack them, or a data-export fault explaining the absence.",
    "NS04": "Escalations at the entity, or peers with a comparable alert mix also not escalating.",
    "NS05": "An explanation for the drop in activity (planned outage, change of scope, divestment).",
    "NS06": "Alerts from the environment or log source in the period, or a documented exclusion from monitoring.",
    "NS07": "Data inside the gap windows, or a documented collection outage.",
    "AN01": "A benign explanation for the outlier (merger, change of scope). On its own an anomaly never becomes a finding.",
    "AN02": "Colleagues showing the same behaviour, which would make it a role pattern rather than an individual one.",
    "AN03": "A documented change (new tooling, new process) that explains the break in trend.",
    "AN04": "Headcount and asset records that reconcile the workload with the activity seen.",
    "PD01": "Evidence the peer group is not comparable, such as a different sector, size or architecture.",
    "DQ01": "A corrected resubmission that passes the integrity checks.",
}


def _status(n_own: int, n_tot: int, n_con: int, dq: float) -> str:
    if n_con > 0: return "contradictory"
    if dq < DQ_MIN or n_tot <= 1: return "ambiguous"
    if n_own >= 2 and n_tot >= 3: return "corroborated"
    return "partially_corroborated"


def _corr(status: str, n_tot: int) -> float:
    if status == "contradictory": return 0.3
    c = 1.0 if n_tot >= 4 else CORR.get(max(0, min(n_tot, 3)), 0.9)
    return min(c, 0.4) if status == "ambiguous" else c


def resolution(f: dict) -> dict:
    """f is the dict built by Store.finding (needs status, supporting_dims, contradicting_dims, n_own_dims, signals, evidence, score_factors)."""
    sup = [d for d in (f.get("supporting_dims") or "").split("|") if d]
    own = [d for d in sup if not d.endswith("(context)")]
    ctx = [d for d in sup if d.endswith("(context)")]
    con = [d for d in (f.get("contradicting_dims") or "").split("|") if d]
    sf = f["score_factors"]; dq = f.get("dq_score") if f.get("dq_score") is not None else 1.0
    n_tot, n_own, n_con = len(sup), len(own), len(con)
    ev = {e["dimension"]: e["strength"] for e in f.get("evidence", []) if isinstance(e, dict) and e.get("counted") and e.get("polarity", 1) > 0}

    def rescore(status, n_after, strength):
        return float(sf["f_impact"] * strength * _corr(status, n_after) * sf["f_persistence"] * sf["f_dq"] / 1.75)

    cf = []
    for d in own:
        rest = [e for e in own if e != d]
        status = _status(len(rest), len(rest) + len(ctx), n_con, dq)
        stg = [ev[e] for e in rest if e in ev]
        strength = float(np.mean(stg)) if stg else sf["f_strength"]
        cf.append({"dimension": d, "label": DIM_LABEL.get(d, d), "status_without": status,
                   "score_without": round(rescore(status, len(rest) + len(ctx), strength), 3), "score_now": round(sf["score"], 3),
                   "weakens": status != f["status"]})
    for d in con:                      # what if the contradicting evidence were not there?
        status = _status(n_own, n_tot, n_con - 1, dq)
        cf.append({"dimension": f"against:{d}", "label": f"Contradicting {DIM_LABEL.get(d, d)}", "status_without": status,
                   "score_without": round(rescore(status, n_tot, sf["f_strength"]), 3), "score_now": round(sf["score"], 3), "weakens": status != f["status"]})
    cf.sort(key=lambda r: r["score_without"])

    missing = [d for d in LOOK_FOR if d not in sup and d not in con]
    status = f["status"]
    if status == "corroborated": gap = "Already corroborated: three or more independent kinds of evidence, none contradicting."
    elif status == "partially_corroborated":
        gap = "One more independent kind of evidence, from a dimension not yet used, would make this corroborated."
    elif status == "ambiguous":
        gap = ("Only one kind of evidence supports it (or the submission quality is low), so it is routed to an examiner. "
               "Independent evidence from another dimension would promote it; a clean contrary record would dismiss it.")
    else:
        gap = "Evidence points both ways: the supporting signals are offset by contradicting evidence. The examiner decides which reading is correct."

    seen, would_clear = set(), []
    for s in f.get("signals", []):
        if s["signal_id"] in seen or s["signal_id"] not in FALSIFIER: continue
        seen.add(s["signal_id"])
        would_clear.append({"signal_id": s["signal_id"], "signal_name": s["signal_name"], "dimension": s["dimension"], "evidence_to_request": FALSIFIER[s["signal_id"]]})
    return {"status_note": gap, "counterfactuals": cf, "would_clear": would_clear[:8],
            "look_next": [{"dimension": d, "label": DIM_LABEL[d], "how": LOOK_FOR[d]} for d in missing],
            "contradicting": [{"dimension": d, "label": DIM_LABEL.get(d, d)} for d in con]}
