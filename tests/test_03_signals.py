"""Step 3 tests — supervisory signal detection.

Structural tests always run; detection tests check each signal against the injected answer key
(data/ground_truth/injections.csv) on the evaluation corpus.
"""
import json
import pandas as pd, pytest
from cyberlens.pipeline import common
from cyberlens.pipeline.signals import robust_z, META

SIG = common.WAREHOUSE / "signals.parquet"
GT = common.ROOT / "data/ground_truth/injections.csv"
needs = pytest.mark.skipif(not SIG.exists() or not GT.exists(), reason="run the signals step first")


def test_robust_z_basic():
    ref = pd.Series([10, 11, 9, 10, 10, 12, 8])
    assert abs(robust_z(pd.Series([10]), ref).iloc[0]) < 1e-9
    assert robust_z(pd.Series([30]), ref).iloc[0] > 5
    assert robust_z(pd.Series([5.0]), pd.Series([5.0, 5.0, 5.0])).iloc[0] == 0      # zero-MAD guard


def test_catalogue_complete():
    assert len(META) == 25
    for sid, m in META.items():
        assert m["dimension"] and m["capabilities"] and m["ps_ref"] and m["class"] and m["kind"] in ("known", "unknown"), sid


@pytest.fixture(scope="module")
def S():
    return pd.read_parquet(SIG)


@pytest.fixture(scope="module")
def gt():
    return pd.read_csv(GT)


def targets(gt, inj, ttype=None):
    g = gt[gt.injection_id == inj]
    return g[g.target_type == ttype] if ttype else g


def fired(S, sid):
    return set(zip(S[S.signal_id == sid].target_id, S[S.signal_id == sid].period))


def entity_periods(S, sid):
    s = S[S.signal_id == sid]; return set(zip(s.cse_id, s.period))


@needs
def test_signal_rows_well_formed(S):
    req = {"signal_uid", "signal_id", "class", "kind", "dimension", "target_type", "target_id", "cse_id", "period",
           "strength", "capabilities", "rationale", "evidence"}
    assert req <= set(S.columns) and S.signal_uid.is_unique
    assert S.signal_id.isin(META).all()
    assert S.strength.between(0.05, 1.0).all()
    assert (S.dimension == S.signal_id.map(lambda x: META[x]["dimension"])).all()
    assert S.rationale.str.len().gt(20).all()
    S.evidence.head(2000).map(json.loads); S.capabilities.head(2000).map(json.loads)


@needs
def test_EG02_fast_closure_recall(S, gt):
    t = targets(gt, "INJ-FASTCLOSE", "case"); f = fired(S, "EG02")
    assert sum((x, p) in f for x, p in zip(t.target_id, t.period)) / len(t) >= 0.99


@needs
def test_EG03_missing_escalation_recall(S, gt):
    L = pd.read_parquet(common.WAREHOUSE / "lifecycle", columns=["case_id", "has_closure"]).set_index("case_id")
    t = targets(gt, "INJ-NOESC", "case"); t = t[t.target_id.map(L.has_closure)]
    f = fired(S, "EG03")
    assert sum((x, p) in f for x, p in zip(t.target_id, t.period)) / len(t) >= 0.95


@needs
def test_EG04_template_analyst_only(S, gt):
    t = targets(gt, "INJ-TEMPLATE"); s = S[S.signal_id == "EG04"]
    assert set(zip(t.target_id, t.period)) == set(zip(s.target_id, s.period))


@needs
def test_EG05_repeat_alerts(S, gt):
    t = set(zip(targets(gt, "INJ-REPEAT").target_id, targets(gt, "INJ-REPEAT").period)); f = fired(S, "EG05")
    assert len(t & f) / len(t) >= 0.9 and len(t & f) / len(f) >= 0.9


@needs
def test_EG06_dead_control(S, gt):
    t = targets(gt, "INJ-DEADCTRL")
    assert set(zip(t.target_id, t.period)) <= fired(S, "EG06")


@needs
def test_EG07_sla_gaming(S):
    assert entity_periods(S, "EG07") == {("CSE03", p) for p in ["2026-07", "2026-08", "2026-09"]}


@needs
def test_EG08_kpi_contradiction_exact(S, gt):
    t = targets(gt, "INJ-KPI-LIE")
    assert entity_periods(S, "EG08") == set(zip(t.cse_id, t.period))


@needs
def test_EG09_bulk_closure(S, gt):
    s = S[S.signal_id == "EG09"]; t = targets(gt, "INJ-BULK")
    assert set(s.target_id) == set(t[t.target_type == "analyst"].target_id)
    ev = json.loads(s.evidence.iloc[0]); assert ev["n_cases"] >= 50
    assert set(ev["case_ids"]) <= set(t[t.target_type == "case"].target_id)


@needs
def test_EG10_escalation_not_acknowledged(S, gt):
    t = targets(gt, "INJ-ESCNORESP", "case"); f = fired(S, "EG10")
    assert sum((x, p) in f for x, p in zip(t.target_id, t.period)) / len(t) == 1.0


@needs
def test_NS01_silent_critical_assets(S, gt):
    t = targets(gt, "INJ-SILENT"); f = fired(S, "NS01")
    assert sum((x, p) in f for x, p in zip(t.target_id, t.period)) / len(t) >= 0.8


@needs
def test_NS02_missing_categories(S):
    s = S[(S.signal_id == "NS02") & (S.cse_id == "CSE10")]
    assert len(s) == 6
    for e in s.evidence.map(json.loads):
        assert {"LateralMovement", "Exfiltration"} <= set(e["missing_categories"])


@needs
def test_NS04_and_NS06_entity_negative_space(S):
    assert {("CSE09", p) for p in ["2026-04", "2026-05", "2026-06", "2026-07", "2026-08", "2026-09"]} <= entity_periods(S, "NS04")
    ot = S[(S.signal_id == "NS06") & (S.cse_id == "CSE01")].evidence.map(lambda e: json.loads(e)["environment"])
    assert (ot == "ot").sum() >= 5


@needs
def test_collection_outage_detected_three_ways(S):
    for sid in ["NS05", "NS07", "AN03"]:
        assert ("CSE12", "2026-08") in entity_periods(S, sid), sid
    assert entity_periods(S, "NS05") == {("CSE12", "2026-08")}


@needs
def test_AN02_unsupervised_finds_template_analyst(S, gt):
    t = targets(gt, "INJ-TEMPLATE")
    assert set(zip(t.target_id, t.period)) <= fired(S, "AN02")


@needs
def test_decoy_automation_not_flagged_as_uninvestigated(S, gt):
    d = set(targets(gt, "DECOY-FASTAUTO").target_id)
    eg01 = set(S[S.signal_id == "EG01"].target_id)
    assert not (d & eg01)                                       # fast, but investigated -> no EG01
    assert len(d & set(S[S.signal_id == "EG02"].target_id)) > 0  # yet it IS unusual (EG02) -> must be resolved by triangulation
