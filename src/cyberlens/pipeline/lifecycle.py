"""Pipeline step 2 — Evidence reconstruction: one row per case with its full operational lifecycle.

  ALERT -> ACKNOWLEDGE -> INVESTIGATE -> ESCALATE -> RESPOND -> CLOSE

For each stage: present?, first timestamp, duration from case open. Also records which stages were
*expected* (escalation for P1 / CII true positives, response for true positives) but missing, and
whether stages happened out of order. This table is the 'lifecycle' and 'process' evidence base
for every downstream signal and is what a supervisor drills into (FR-12, FR-17).

usage:  python -m cyberlens.pipeline.lifecycle [--budget SECONDS] [--force]
"""
from __future__ import annotations
import argparse, sys, time
import numpy as np, pandas as pd
from .common import WAREHOUSE, log_event

INVESTIGATIVE = {"triage", "enrich", "query_logs", "scope_assets", "request_info"}
DEEP = {"enrich", "query_logs", "scope_assets", "request_info"}       # beyond the triage click
RESPONSE = {"contain", "eradicate", "recover"}
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
STAGE_CODE = [("has_alert", "A"), ("has_ack", "K"), ("has_investigation", "I"), ("has_escalation", "E"), ("has_response", "R"), ("has_closure", "C")]


def minutes(a, b):
    return (a - b).dt.total_seconds() / 60


def reconstruct(t: dict) -> pd.DataFrame:
    cases, alerts, ev, esc, disp, assets = (t[k] for k in ["cases", "alerts", "investigation_events", "escalations", "dispositions", "assets"])
    a = alerts[alerts.case_id.notna()].merge(assets[["asset_id", "criticality", "is_cii", "environment"]], on="asset_id", how="left")
    a["sev_rank"] = a.severity.map(SEV_RANK)
    ag = a.sort_values("created_at").groupby("case_id").agg(
        n_alerts=("alert_id", "size"), first_alert_at=("created_at", "min"), last_alert_at=("created_at", "max"),
        alert_ack_at=("acknowledged_at", "min"), max_sev_rank=("sev_rank", "max"), category=("category", "first"),
        detector_id=("detector_id", "first"), primary_asset=("asset_id", "first"), source_control_id=("source_control_id", "first"),
        log_source=("log_source", "first"), max_asset_criticality=("criticality", "max"), any_cii=("is_cii", "max"),
        environment=("environment", "first"), n_assets=("asset_id", "nunique"))
    e = ev.copy()
    e["is_inv"] = e.action.isin(INVESTIGATIVE); e["is_deep"] = e.action.isin(DEEP); e["is_resp"] = e.action.isin(RESPONSE)
    e["is_note"] = e.action.eq("add_note") & e.note_text.notna()
    e = e.sort_values(["case_id", "seq"])
    eg = e.groupby("case_id").agg(
        n_events=("event_id", "size"),
        n_investigative=("is_inv", "sum"), n_deep_investigative=("is_deep", "sum"), n_response_events=("is_resp", "sum"),
        n_notes=("is_note", "sum"), n_actors=("actor_id", "nunique"), first_actor=("actor_id", "first"),
        action_path=("action", ">".join))
    for flag, col in [("is_inv", "first_investigate_at"), ("is_resp", "first_response_at")]:
        eg[col] = e[e[flag]].groupby("case_id").ts.min()
    eg["ack_event_at"] = e[e.action.eq("acknowledge")].groupby("case_id").ts.min()
    eg["close_event_at"] = e[e.action.eq("close")].groupby("case_id").ts.max()
    eg["automated"] = e.assign(auto=e.actor_id.eq("SOAR-AUTO")).groupby("case_id").auto.any()
    e["note_len"] = e.note_text.str.len()
    note = e[e.is_note].groupby("case_id").agg(note_hash=("note_hash", "first"), note_len=("note_len", "mean"))
    xg = esc.sort_values("escalated_at").groupby("case_id").agg(
        n_escalations=("escalation_id", "size"), first_escalated_at=("escalated_at", "min"),
        escalation_ack_at=("acknowledged_at", "min"), escalation_unacked=("acknowledged_at", lambda s: s.isna().any()),
        escalated_to=("to_party", "last"))
    d = disp.set_index("case_id")[["disposition", "closed_at", "closed_by", "close_code", "root_cause_recorded", "remediation_actions", "remediation_source"]]

    L = cases.set_index("case_id").join([ag, eg, note, xg, d], how="left")
    L["severity"] = L.max_sev_rank.map({v: k for k, v in SEV_RANK.items()})
    L["ack_at"] = L[["alert_ack_at", "ack_event_at"]].min(axis=1)
    for c in ["n_alerts", "n_events", "n_investigative", "n_deep_investigative", "n_response_events", "n_notes", "n_escalations"]:
        L[c] = L[c].fillna(0).astype(int)
    L["any_cii"] = L.any_cii.astype("boolean").fillna(False).astype(bool)
    L["automated"] = L.automated.astype("boolean").fillna(False).astype(bool)
    L["escalation_unacked"] = L.escalation_unacked.astype("boolean").fillna(False).astype(bool)
    L["has_remediation"] = L.remediation_actions.notna()
    # stage presence
    L["has_alert"] = L.n_alerts > 0
    L["has_ack"] = L.ack_at.notna()
    L["has_investigation"] = L.n_investigative > 0
    L["has_escalation"] = L.n_escalations > 0
    L["has_response"] = (L.n_response_events > 0) | L.has_remediation
    L["has_closure"] = L.closed_at.notna()
    # expectations (what a supervisor would expect to find)
    tp_like = L.disposition.isin(["true_positive", "undetermined"])
    L["escalation_expected"] = L.has_closure & tp_like & (L.priority.eq("P1") | L.any_cii)
    L["response_expected"] = L.has_closure & L.disposition.eq("true_positive")
    L["investigation_expected"] = L.has_closure & L.priority.isin(["P1", "P2", "P3"])
    exp = {"has_ack": L.has_closure, "has_investigation": L.investigation_expected,
           "has_escalation": L.escalation_expected, "has_response": L.response_expected}
    ms = pd.Series("", index=L.index)
    for k, m in exp.items():
        ms = ms + np.where(m & ~L[k], k[4:] + ";", "")
    L["missing_stages"] = ms.str.rstrip(";")
    # durations (minutes from case open)
    for col, src in [("time_to_ack_min", "ack_at"), ("time_to_investigate_min", "first_investigate_at"),
                     ("time_to_escalate_min", "first_escalated_at"), ("time_to_respond_min", "first_response_at"),
                     ("time_to_close_min", "closed_at")]:
        L[col] = minutes(L[src], L.opened_at)
    L["escalation_ack_min"] = minutes(L.escalation_ack_at, L.first_escalated_at)
    L["sla_ratio"] = L.time_to_close_min / L.sla_target_min
    L["sla_met"] = np.where(L.has_closure, L.sla_ratio <= 1, np.nan)
    # ordering: each present stage must not precede an earlier present stage (1 min tolerance)
    seq = ["ack_at", "first_investigate_at", "first_response_at", "closed_at"]
    ooo = np.zeros(len(L), bool); reason = [""] * len(L)
    for i, x in enumerate(seq):
        for y in seq[i + 1:]:
            bad = (L[y] < L[x] - pd.Timedelta(minutes=1)).to_numpy()
            ooo |= bad
            for j in np.flatnonzero(bad): reason[j] = reason[j] or f"{y}<{x}"
    L["out_of_order"] = ooo; L["out_of_order_reason"] = reason
    lp = pd.Series("", index=L.index)
    for col, code in STAGE_CODE:
        lp = lp + np.where(L[col], code, "")
    L["lifecycle_path"] = lp
    keep = ["cse_id", "period", "priority", "severity", "status", "assigned_group", "assignee_id", "opened_at", "sla_target_min",
            "reassignment_count", "reopen_count", "n_alerts", "first_alert_at", "last_alert_at", "category", "detector_id",
            "primary_asset", "n_assets", "max_asset_criticality", "any_cii", "environment", "source_control_id", "log_source",
            "ack_at", "n_events", "n_investigative", "n_deep_investigative", "n_notes", "note_hash", "note_len", "n_actors",
            "first_actor", "automated", "action_path", "first_investigate_at", "n_escalations", "first_escalated_at",
            "escalation_ack_at", "escalation_unacked", "escalated_to", "n_response_events", "first_response_at",
            "has_remediation", "remediation_actions", "remediation_source", "disposition", "closed_at", "closed_by",
            "close_code", "root_cause_recorded", "has_alert", "has_ack", "has_investigation", "has_escalation",
            "has_response", "has_closure", "investigation_expected", "escalation_expected", "response_expected",
            "missing_stages", "time_to_ack_min", "time_to_investigate_min", "time_to_escalate_min", "time_to_respond_min",
            "time_to_close_min", "escalation_ack_min", "sla_ratio", "sla_met", "out_of_order", "out_of_order_reason", "lifecycle_path"]
    return L[keep].reset_index()


def load_partition(part: str) -> dict:
    tabs = ["cases", "alerts", "investigation_events", "escalations", "dispositions", "assets"]
    return {k: pd.read_parquet(WAREHOUSE / k / f"{part}.parquet") for k in tabs}


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--budget", type=float, default=1e9); ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv); out = WAREHOUSE / "lifecycle"; out.mkdir(parents=True, exist_ok=True)
    t0, n = time.time(), 0
    for p in sorted((WAREHOUSE / "cases").glob("*.parquet")):
        dst = out / p.name
        if dst.exists() and dst.stat().st_mtime >= p.stat().st_mtime and not a.force: continue
        if time.time() - t0 > a.budget: print("budget exhausted — re-run to continue"); break
        L = reconstruct(load_partition(p.stem)); L.to_parquet(dst, index=False); n += 1
        print(p.stem, f"cases={len(L)} paths={L.lifecycle_path.value_counts().head(3).to_dict()}", flush=True)
    if n: log_event("lifecycle", partitions=n)
    print(f"reconstructed={n}")


if __name__ == "__main__":
    main(sys.argv[1:])
