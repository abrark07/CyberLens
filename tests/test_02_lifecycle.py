"""Step 2 tests — lifecycle reconstruction."""
import pandas as pd, pytest
from cyberlens.pipeline import common
from cyberlens.pipeline.lifecycle import reconstruct

T = pd.Timestamp("2026-06-01 10:00")
m = lambda x: T + pd.Timedelta(minutes=x)


def fixture():
    cases = pd.DataFrame({
        "case_id": ["C1", "C2", "C3", "C4", "C5", "C6"], "cse_id": "X", "period": "2026-06",
        "opened_at": [T] * 6, "priority": ["P1", "P2", "P1", "P2", "P3", "P3"], "assigned_group": "L1",
        "assignee_id": "A1", "alert_count": 1, "sla_target_min": [480, 1440, 480, 1440, 4320, 4320],
        "status": ["closed"] * 5 + ["in_progress"], "reassignment_count": 0, "reopen_count": 0})
    alerts = pd.DataFrame({"alert_id": [f"AL{i}" for i in range(1, 7)], "case_id": cases.case_id, "created_at": [T] * 6,
                           "acknowledged_at": [m(5), m(5), m(5), m(5), m(60), m(5)], "severity": ["critical", "high", "critical", "high", "medium", "medium"],
                           "category": "Execution", "detector_id": "D1", "asset_id": ["S1", "W1", "S1", "W1", "W1", "W1"],
                           "source_control_id": "X-CT-EDR", "log_source": "edr_telemetry"})
    assets = pd.DataFrame({"asset_id": ["S1", "W1"], "criticality": [4, 1], "is_cii": [True, False], "environment": "it"})
    ev = pd.DataFrame([
        ("C1", 1, m(5), "acknowledge"), ("C1", 2, m(10), "triage"), ("C1", 3, m(20), "query_logs"), ("C1", 4, m(30), "add_note"),
        ("C1", 5, m(40), "contain"), ("C1", 6, m(90), "close"),
        ("C2", 1, m(5), "acknowledge"), ("C2", 2, m(6), "close"),
        ("C3", 1, m(5), "acknowledge"), ("C3", 2, m(9), "triage"), ("C3", 3, m(15), "close"),
        ("C4", 1, m(5), "acknowledge"), ("C4", 2, m(9), "triage"), ("C4", 3, m(100), "close"),
        ("C5", 1, m(60), "acknowledge"), ("C5", 2, m(2), "triage"), ("C5", 3, m(30), "close"),
        ("C6", 1, m(5), "acknowledge"), ("C6", 2, m(9), "triage")], columns=["case_id", "seq", "ts", "action"])
    ev["event_id"] = ev.case_id + ev.seq.astype(str); ev["actor_id"] = "A1"
    ev["note_text"] = ev.action.map({"add_note": "Reviewed host; contained"}); ev["note_hash"] = ev.note_text.map(lambda x: "h1" if isinstance(x, str) else None)
    esc = pd.DataFrame({"escalation_id": ["E1", "E4"], "case_id": ["C1", "C4"], "escalated_at": [m(25), m(20)],
                        "acknowledged_at": [m(35), pd.NaT], "to_party": ["IR_team", "L3"]})
    disp = pd.DataFrame({"case_id": ["C1", "C2", "C3", "C4", "C5"], "disposition": ["true_positive", "benign_positive", "true_positive", "false_positive", "benign_positive"],
                         "closed_at": [m(90), m(6), m(15), m(100), m(30)], "closed_by": "A1", "close_code": "x", "root_cause_recorded": True,
                         "remediation_actions": ["IsolateDevice", None, None, None, None], "remediation_source": ["generated", None, None, None, None]})
    return {"cases": cases, "alerts": alerts, "investigation_events": ev, "escalations": esc, "dispositions": disp, "assets": assets}


def test_reconstruction_fixture():
    L = reconstruct(fixture()).set_index("case_id")
    assert len(L) == 6
    assert L.loc["C1", "lifecycle_path"] == "AKIERC" and L.loc["C1", "missing_stages"] == ""
    assert L.loc["C1", "time_to_close_min"] == 90 and L.loc["C1", "time_to_escalate_min"] == 25
    assert L.loc["C1", "escalation_ack_min"] == 10 and L.loc["C1", "any_cii"]
    assert L.loc["C2", "missing_stages"] == "investigation" and not L.loc["C2", "has_investigation"]
    assert set(L.loc["C3", "missing_stages"].split(";")) == {"escalation", "response"}
    assert L.loc["C3", "escalation_expected"] and L.loc["C3", "response_expected"]
    assert L.loc["C4", "escalation_unacked"] and L.loc["C4", "has_escalation"]
    assert L.loc["C5", "out_of_order"] and "first_investigate_at<ack_at" in L.loc["C5", "out_of_order_reason"]
    assert not L.loc["C6", "has_closure"] and L.loc["C6", "missing_stages"] == "" and pd.isna(L.loc["C6", "sla_met"])
    assert L.loc["C1", "sla_met"] == 1 and L.loc["C1", "severity"] == "critical"


LC = common.WAREHOUSE / "lifecycle"
GT = common.ROOT / "data/ground_truth/injections.csv"
needs = pytest.mark.skipif(not LC.exists() or not GT.exists(), reason="run lifecycle step first")


@pytest.fixture(scope="module")
def lc():
    return pd.read_parquet(LC).set_index("case_id")


@pytest.fixture(scope="module")
def gt():
    return pd.read_csv(GT)


def cases_of(gt, inj):
    return gt[(gt.injection_id == inj) & (gt.target_type == "case")].target_id


@needs
def test_one_row_per_case(lc):
    cases = pd.read_parquet(common.WAREHOUSE / "cases", columns=["case_id"])
    assert len(lc) == len(cases) and lc.index.is_unique


@needs
def test_healthy_lifecycles_are_mostly_complete(lc):
    clean = lc[lc.cse_id.isin(["CSE05", "CSE10", "CSE12"]) & lc.has_closure]
    assert clean.out_of_order.mean() < 0.01
    assert (clean.time_to_close_min >= 0).all()
    assert clean.has_ack.mean() > 0.99 and clean.has_investigation.mean() > 0.95


@needs
def test_injected_fast_closures_visible(lc, gt):
    x = lc.loc[cases_of(gt, "INJ-FASTCLOSE")]
    assert len(x) > 500 and (x.time_to_close_min < 5).all()


@needs
def test_injected_missing_escalations_visible(lc, gt):
    x = lc.loc[cases_of(gt, "INJ-NOESC")]
    x = x[x.has_closure]                       # open cases are not yet expected to have escalated
    assert len(x) > 50 and (~x.has_escalation).all() and x.escalation_expected.all()
    assert x.missing_stages.str.contains("escalation").all()


@needs
def test_injected_escalation_without_response_visible(lc, gt):
    x = lc.loc[cases_of(gt, "INJ-ESCNORESP")]
    assert x.escalation_unacked.all()


@needs
def test_bulk_closures_have_no_investigation(lc, gt):
    x = lc.loc[cases_of(gt, "INJ-BULK")]
    assert len(x) == 60 and (~x.has_investigation).all() and (x.disposition == "false_positive").all()
    assert x.closed_at.max() - x.closed_at.min() <= pd.Timedelta(minutes=6)


@needs
def test_decoy_automation_is_fast_but_fully_evidenced(lc, gt):
    x = lc.loc[cases_of(gt, "DECOY-FASTAUTO")]
    x = x[x.has_closure]
    assert x.automated.all() and (x.time_to_close_min < 3.5).all()
    assert x.has_investigation.all() and (x.n_deep_investigative >= 1).mean() > 0.9
