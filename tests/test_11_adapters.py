"""Adapters: a Splunk-style and a ServiceNow-style export become schema tables that the quality gate can ingest."""
import os, subprocess, sys, pathlib
import pandas as pd, pytest
from cyberlens import adapters, exporter

ROOT = pathlib.Path(__file__).resolve().parents[1]


def splunk(d):
    pd.DataFrame({
        "event_id": ["E1", "E2", "E3"], "_time": ["2026-10-02 09:15:00", "2026-10-03T11:00:00Z", "2026-11-01 08:00:00"],
        "rule_id": ["R1", "R1", "R2"], "rule_name": ["Brute force", "Brute force", "Beacon"], "mitre_tactic": ["credential-access"] * 2 + ["command-and-control"],
        "mitre_technique_id": ["T1110", "T1110", "T1071"], "urgency": ["high", "medium", "critical"], "dest": ["srv-1", "srv-1", "srv-2"],
        "incident_id": ["INC1", "INC1", "INC2"], "review_time": ["2026-10-02 09:20:00", None, "2026-11-01 08:05:00"], "owner": ["alice", "alice", "bob"],
        "status_label": ["Closed", "Closed", "New"], "closed_time": ["2026-10-04 10:00:00", "2026-10-04 10:00:00", None],
        "disposition_label": ["true positive", "true positive", None]}).to_csv(d / "notable_events.csv", index=False)


def snow(d):
    pd.DataFrame({
        "number": ["INC001", "INC002"], "opened_at": ["2026-10-02 09:00:00", "2026-10-05 10:00:00"], "priority": ["1 - Critical", "3 - Moderate"],
        "assignment_group": ["L2", "L1"], "assigned_to": ["alice", "bob"], "state": ["Closed", "In Progress"], "reassignment_count": ["1", "0"],
        "reopen_count": ["0", "0"], "closed_at": ["2026-10-02 12:00:00", None], "closed_by": ["alice", None],
        "close_code": ["Solved (Permanently)", None], "escalated_at": ["2026-10-02 09:30:00", None], "escalated_from": ["L1", None],
        "escalated_to": ["CISO", None], "escalation_reason": ["severity", None]}).to_csv(d / "incident.csv", index=False)


def test_profiles_are_listed_and_valid():
    P = adapters.profiles()
    assert {"splunk_es_notable", "servicenow_incident"} <= set(P)
    for name, p in P.items():
        for t, spec in p["tables"].items():
            assert t in adapters.SCHEMA
            assert set(spec["columns"]) <= set(adapters.SCHEMA[t]["fields"]), (name, t)


def test_splunk_notables_become_alerts_and_cases(tmp_path):
    src, out = tmp_path / "src", tmp_path / "out"; src.mkdir(); splunk(src)
    r = adapters.convert("splunk_es_notable", src, "CSE01", "2026-10", out)
    a, c = pd.read_csv(out / "alerts.csv"), pd.read_csv(out / "cases.csv")
    assert len(a) == 2 and len(c) == 1                                  # November is outside the period; one case per incident
    assert set(a.severity) == {"high", "medium"} and a.created_at.str.match(r"\d{4}-\d\d-\d\dT").all()
    assert c.priority.iloc[0] == "P2"
    assert "asset_id" not in r["tables"]["alerts"]["not_supplied"] and "acknowledged_at" not in r["tables"]["alerts"]["not_supplied"]
    assert "investigation_events" in r["not_covered_by_profile"]


def test_servicenow_incidents_become_cases_dispositions_escalations(tmp_path):
    src, out = tmp_path / "src", tmp_path / "out"; src.mkdir(); snow(src)
    adapters.convert("servicenow_incident", src, "CSE02", "2026-10", out)
    d, e = pd.read_csv(out / "dispositions.csv"), pd.read_csv(out / "escalations.csv")
    assert len(d) == 1 and d.disposition.iloc[0] == "true_positive"
    assert e.escalation_id.iloc[0] == "INC001-ESC" and e.to_party.iloc[0] == "CISO"


def test_missing_source_column_is_reported_not_invented(tmp_path):
    src, out = tmp_path / "src", tmp_path / "out"; src.mkdir(); splunk(src)
    df = pd.read_csv(src / "notable_events.csv").drop(columns=["dest"]); df.to_csv(src / "notable_events.csv", index=False)
    r = adapters.convert("splunk_es_notable", src, "CSE01", "2026-10", out)
    assert "dest" in r["missing_source_columns"]["alerts"] and "asset_id" in r["tables"]["alerts"]["not_supplied"]


def test_converted_export_packs_signs_and_passes_the_quality_gate(tmp_path):
    src, raw, sub, wh = tmp_path / "src", tmp_path / "raw", tmp_path / "subs", tmp_path / "wh"; src.mkdir(); wh.mkdir(); splunk(src)
    adapters.convert("splunk_es_notable", src, "CSE01", "2026-10", raw)
    k = exporter.keygen(str(tmp_path / "CSE01"))
    exporter.pack(raw, "CSE01", "2026-10", k["private"], sub / "CSE01" / "2026-10", salt_file=k["salt"])
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "CYBERLENS_SUBMISSIONS": str(sub), "CYBERLENS_WAREHOUSE": str(wh), "PYTHONWARNINGS": "ignore"}
    r = subprocess.run([sys.executable, "-m", "cyberlens.pipeline.ingest"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    assert (wh / "alerts").exists() and len(pd.read_parquet(wh / "alerts")) == 2
    dq = pd.read_parquet(wh / "dq_score")
    assert dq.dq_score.iloc[0] < 1.0                                   # tables the export could not supply lower the score, openly
