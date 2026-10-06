"""Step 6 tests — validation against expert-review ground truth and baselines (SIH26157 §8)."""
import json
import pytest
from cyberlens.pipeline import common

REP = common.WAREHOUSE / "validation" / "validation_report.json"
needs = pytest.mark.skipif(not REP.exists(), reason="run the validate step first")


@pytest.fixture(scope="module")
def rep():
    return json.loads(REP.read_text())


@needs
def test_alert_samples_beat_manual_sampling(rep):
    a = {r["k"]: r for r in rep["alert_sampling"]}
    for k in (25, 50, 100):
        assert a[k]["cyberlens_precision"] >= .9
        assert a[k]["cyberlens_precision"] >= 10 * a[k]["random_precision"]
        assert a[k]["cyberlens_precision"] > a[k]["audit_precision"]
        assert a[k]["cyberlens_recall"] > 10 * a[k]["random_recall"]


@needs
def test_entity_ranking_beats_kpi_dashboards(rep):
    e = rep["entity_ranking"]
    assert e["cyberlens_sri"]["auc"] >= .85
    assert e["cyberlens_sri"]["auc"] - e["kpi_dashboard_observed"]["auc"] >= .2
    assert e["cyberlens_sri"]["auc"] - e["kpi_dashboard_reported"]["auc"] >= .2
    assert e["cyberlens_sri"]["hit_at_3"] >= .9


@needs
def test_every_weakness_detected_and_surfaced(rep):
    W = rep["weakness_detection"]
    for w in W:
        if w["injection"] == "DECOY-FASTAUTO":
            assert w["contradictory"] == 1.0                 # healthy automation is routed to examiners, not reported
            continue
        assert w["detected_by_a_signal"] >= .8, w
        assert w["corroborated"] + w["partially_corroborated"] >= .75, w


@needs
def test_workload_reduction_and_report(rep):
    assert rep["workload"]["reduction_factor"] >= 100
    md = (common.ROOT / "docs/VALIDATION.md").read_text()
    for h in ["Alert-sample prioritisation", "Entity prioritisation", "Detection by weakness type", "Workload", "Caveats"]:
        assert h in md
