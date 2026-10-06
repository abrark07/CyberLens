"""Step 7 tests — API backend: views, drill-down, examiner decisions, data intake and pipeline execution."""
import io, json, time, zipfile
import pandas as pd, pytest
from cyberlens.pipeline import common

pytestmark = pytest.mark.skipif(not (common.WAREHOUSE / "review_queues.parquet").exists(), reason="run the pipeline first")


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from cyberlens.api.app import app
    return TestClient(app)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Isolate writes (reviews DB, audit log, uploaded submissions) from the real data folder."""
    from cyberlens.api import reviews, app as appmod
    monkeypatch.setattr(reviews, "DB", tmp_path / "reviews.db")
    monkeypatch.setattr(common, "WAREHOUSE", tmp_path / "wh")
    monkeypatch.setattr(appmod, "SUBMISSIONS", tmp_path / "subs")
    return tmp_path


def test_health_and_meta(client):
    assert client.get("/api/health").json()["results_ready"] is True
    m = client.get("/api/meta").json()
    assert len(m["periods"]) == 6 and len(m["capabilities"]) == 8 and len(m["entities"]) == 12


def test_overview(client):
    o = client.get("/api/overview").json()
    assert len(o["ranking"]) == 12 and len(o["heatmap"]) == 96
    assert [r["rank"] for r in o["ranking"]] == list(range(1, 13))
    assert all(len(r["trend"]) == 6 for r in o["ranking"])
    assert client.get("/api/overview?period=1999-01").status_code == 404


def test_entity_view(client):
    e = client.get("/api/entities/CSE09?period=2026-09").json()
    assert len(e["capabilities"]) == 8 and len(e["kpis"]) == 5
    esc = next(o for o in e["observed"] if o["metric"] == "esc_coverage")
    assert esc["value"] < 0.1 < esc["peer_median"]                      # the injected escalation failure is visible
    liar = client.get("/api/entities/CSE11?period=2026-09").json()
    assert any(k["flag"] for k in liar["kpis"])                            # self-reported KPI contradicted
    assert client.get("/api/entities/NOPE").status_code == 404


def test_queues_and_export(client):
    q = client.get("/api/queues?queue=alert_sample").json()
    assert q["items"] and {"finding_id", "supporting_dims", "status"} <= set(q["items"][0])
    for name in ["process", "control", "examiner_judgement", "alert_sample_by_entity", "entity"]:
        assert client.get(f"/api/queues?queue={name}").status_code == 200
    csv = client.get("/api/queues/export.csv?queue=process")
    assert csv.status_code == 200 and csv.text.startswith("queue,") and "attachment" in csv.headers["content-disposition"]


def test_findings_and_drilldown(client):
    page = client.get("/api/findings?status=corroborated&level=case&limit=5").json()
    assert page["total"] > 0 and all(i["status"] == "corroborated" for i in page["items"])
    f = client.get(f"/api/findings/{page['items'][0]['finding_id']}").json()
    assert f["signals"] and set(f["score_factors"]) >= {"f_impact", "f_corroboration", "score"}
    c = client.get(f"/api/cases/{f['target_id']}").json()
    assert [s["stage"] for s in c["stages"]][0] == "Alert raised" and c["alerts"] and c["events"]
    assert client.get("/api/assets/CSE01-AS-IDP").json()["asset"]["asset_type"] == "identity_system"
    assert client.get("/api/controls/CSE07-CT-NDR").json()["by_period"]
    a = client.get("/api/analysts/CSE05-AN06").json()
    assert a["top_notes"][0]["n"] > 10                                     # template notes repeat
    assert client.get("/api/cases/CSE01-CAS-209901-000000").status_code == 404


def test_review_flow_is_validated_and_audited(client, sandbox):
    fid = client.get("/api/findings?limit=1").json()["items"][0]["finding_id"]
    r = client.post(f"/api/findings/{fid}/review", json={"decision": "dismiss", "note": ""})
    assert r.status_code == 422                                            # dismissals need a reason
    assert client.post(f"/api/findings/{fid}/review", json={"decision": "maybe"}).status_code == 422
    ok = client.post(f"/api/findings/{fid}/review", json={"decision": "accept", "note": "verified", "examiner": "t1"}).json()
    assert ok["audit_hash"]
    assert client.get(f"/api/findings/{fid}").json()["reviews"][0]["decision"] == "accept"
    cal = client.get("/api/reviews").json()["calibration"]
    assert cal and cal[0]["agreement"] == 1.0
    assert common.verify_audit_log(sandbox / "wh" / "audit_log.jsonl") == (True, 1)


def test_catalog_validation_quality_audit(client):
    assert len(client.get("/api/signals/catalog").json()["signals"]) == 25
    v = client.get("/api/validation").json()
    assert v["entity_ranking"]["cyberlens_sri"]["auc"] > .8
    assert len(client.get("/api/data-quality").json()["scores"]) == 72
    assert client.get("/api/audit").json()["valid"] is True


def test_submission_upload(client, sandbox):
    src = common.SUBMISSIONS / "CSE05" / "2026-04"
    files = [("files", ("cases.csv.gz", (src / "cases.csv.gz").read_bytes())), ("files", ("notes.txt", b"x"))]
    r = client.post("/api/submissions", data={"cse_id": "CSE13", "period": "2026-10"}, files=files).json()
    assert r["saved"] == ["cases.csv.gz"] and r["rejected"] == ["notes.txt"] and "alerts" in r["missing_tables"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for f in src.iterdir(): z.writestr(f"export/{f.name}", f.read_bytes())          # includes manifest.json / manifest.sig when the corpus is signed
    r = client.post("/api/submissions", data={"cse_id": "CSE13", "period": "2026-10"}, files=[("files", ("sub.zip", buf.getvalue()))]).json()
    assert len([x for x in r["saved"] if not x.startswith("manifest")]) == 8 and r["missing_tables"] == []
    assert (sandbox / "subs" / "CSE13" / "2026-10" / "alerts.csv.gz").exists()
    bad = client.post("/api/submissions", data={"cse_id": "../x", "period": "2026-10"}, files=files)
    assert bad.status_code == 422


def test_pipeline_execution_via_api(client):
    assert client.post("/api/pipeline/run", json={"stages": ["nonsense"]}).status_code == 422
    job = client.post("/api/pipeline/run", json={"stages": ["validate"]}).json()
    assert job["state"] == "running"
    assert client.post("/api/pipeline/run", json={}).status_code == 409     # one run at a time
    for _ in range(120):
        st = client.get("/api/pipeline/status").json()
        if st["state"] != "running": break
        time.sleep(1)
    assert st["state"] == "succeeded" and st["stages"][0]["state"] == "done"
    assert client.get("/api/pipeline").json()["history"][0]["run_id"] == job["run_id"]


def test_spa_served(client):
    r = client.get("/entities/CSE01")
    assert r.status_code == 200 and "<div id=\"root\">" in r.text
    assert client.get("/api/does-not-exist").status_code == 404
