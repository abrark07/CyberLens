"""Step 8 tests — sensitivity analysis, ablation, assurance sampling, counterfactual guidance, evidence pack, signed submissions."""
import gzip, json, shutil
import numpy as np, pandas as pd, pytest
from scipy.stats import hypergeom
from cyberlens.pipeline import common, ingest, sampling, signals, validate
from cyberlens import exporter

ready = pytest.mark.skipif(not (common.WAREHOUSE / "review_queues.parquet").exists(), reason="run the pipeline first")
SRC = common.SUBMISSIONS / "CSE05" / "2026-04"


# ---------------------------------------------------------------- sensitivity analysis plumbing
def test_scale_params_keeps_counts_whole_and_proportions_bounded():
    p = {"k": 3, "unresolved_share": 0.5, "sim_threshold": 0.9, "alpha": 1e-6, "floor_minutes": {"P1": 30}, "min_severity": "medium", "flag": True}
    hi = signals.scale_params(p, 1.2)
    assert hi["k"] == 4 and isinstance(hi["k"], int)
    assert hi["sim_threshold"] < 1 and abs(hi["unresolved_share"] - 0.6) < 1e-9
    assert abs(hi["floor_minutes"]["P1"] - 36) < 1e-9 or hi["floor_minutes"]["P1"] == 36
    assert hi["min_severity"] == "medium" and hi["flag"] is True
    assert signals.scale_params(p, 0.8)["k"] == 2


# ---------------------------------------------------------------- assurance sampling arithmetic
def test_required_sample_is_exact_hypergeometric_minimum():
    for N, p in [(7000, .05), (7000, .02), (500, .10), (120, .05)]:
        n = sampling.required_sample(N, p, .95); D = int(np.ceil(p * N))
        assert hypergeom.pmf(0, N, D, n) <= .05 + 1e-12
        assert hypergeom.pmf(0, N, D, n - 1) > .05
    assert 58 <= sampling.required_sample(7000, .05) <= 60            # the textbook ~59 for 5% / 95%


def test_clean_sample_bound_round_trips_with_required_sample():
    N = 7000; n = sampling.required_sample(N, .05)
    assert abs(sampling.clean_sample_bound(N, n) - .05) < .002
    assert sampling.clean_sample_bound(N, 2 * n) < sampling.clean_sample_bound(N, n)      # a larger clean sample proves more
    assert sampling.clean_sample_bound(100, 100) == 0.0                                  # reviewed everything, nothing found


@ready
def test_sampling_plan_and_draw_are_reproducible_and_exclude_flagged():
    F = pd.read_parquet(common.WAREHOUSE / "scored_findings.parquet", columns=["level", "target_id", "status", "cse_id", "period"])
    L = pd.read_parquet(common.WAREHOUSE / "lifecycle", columns=["case_id", "cse_id", "period", "severity", "priority"])
    L = L[(L.cse_id == "CSE05") & (L.period == "2026-09")]
    plan1, draw1, strat = sampling.build(F[F.cse_id == "CSE05"], L)
    plan2, draw2, _ = sampling.build(F[F.cse_id == "CSE05"], L)
    pd.testing.assert_frame_equal(draw1, draw2)                                         # seeded: same cases every time
    flagged = set(strat[strat.stratum != "unflagged"].case_id)
    assert not (set(draw1.case_id) & flagged)                                           # the sample is drawn only from unflagged cases
    assert draw1.case_id.is_unique and (draw1["order"].values == np.arange(1, len(draw1) + 1)).all()
    assert plan1.n_for_5pct.iloc[0] <= plan1.n_for_2pct.iloc[0] <= plan1.n_for_1pct.iloc[0]


# ---------------------------------------------------------------- ablation and effort
@ready
def test_triangulation_beats_raw_signal_ranking_and_decoy_is_not_reported():
    gt, F, O, feat, L, S = validate.load()
    ab, eff, dec = validate.ablation_and_effort(gt, F, L, S)
    p50 = {r["method"]: r["precision"] for r in ab if r["k"] == 50}
    assert p50["cyberlens_score"] > p50["signal_strength_only"] + .3
    assert p50["cyberlens_score"] > p50["impact_x_strength"]
    assert dec["flagged_actionable_by_cyberlens"] == 0 and dec["routed_to_examiner_as_contradictory"] == dec["decoy_cases"] > 0
    cl = next(r for r in eff if r["method"] == "cyberlens_score" and r["target_recall"] == .8)
    rnd = next(r for r in eff if r["method"] == "random_sampling" and r["target_recall"] == .8)
    assert cl["median_cases_to_review"] * 10 < rnd["median_cases_to_review"]


@ready
def test_sampling_claims_hold_against_ground_truth():
    gt, F, O, feat, L, S = validate.load()
    r = validate.sampling_check(gt, F, L)
    assert r["clean_samples_whose_bound_holds"] == r["clean_samples"]                   # every stated bound was true
    assert r["max_unflagged_miss_rate"] < .05


# ---------------------------------------------------------------- counterfactual guidance
@ready
def test_resolution_is_consistent_with_triangulation_rules():
    from cyberlens.api.store import Store
    s = Store(); F = s.findings
    f = F[(F.level == "case") & (F.status == "corroborated")].sort_values("score", ascending=False).iloc[0]
    r = s.finding(f.finding_id)["resolution"]
    assert r["counterfactuals"] and all(c["score_without"] <= c["score_now"] + 1e-9 for c in r["counterfactuals"] if not c["dimension"].startswith("against:"))
    assert any(c["weakens"] for c in r["counterfactuals"])                              # a two-dimension case loses status if one dimension goes
    assert r["would_clear"] and all(c["evidence_to_request"] for c in r["would_clear"])
    c = F[F.status == "contradictory"].iloc[0]
    rc = s.finding(c.finding_id)["resolution"]
    assert any(x["dimension"].startswith("against:") and x["weakens"] for x in rc["counterfactuals"])
    from cyberlens.api.explain import FALSIFIER
    assert all(sid in FALSIFIER for sid in signals.META)                                  # every signal has a falsifier


# ---------------------------------------------------------------- signed, minimised submissions
@pytest.fixture
def keys(tmp_path):
    k = exporter.keygen(str(tmp_path / "keys" / "CSE05"))
    trust = tmp_path / "trust"; trust.mkdir(); shutil.copy(k["public"], trust / "CSE05.pub.pem")
    return {**k, "trust": trust, "dir": tmp_path}


def test_pack_minimises_pseudonymises_and_signs(keys):
    out = keys["dir"] / "out"
    raw = keys["dir"] / "raw"; shutil.copytree(SRC, raw)
    cases = pd.read_csv(raw / "cases.csv.gz", dtype=str); cases["analyst_email"] = "a@b.c"
    cases.to_csv(raw / "cases.csv.gz", index=False)                                      # an extra, unlisted column that must not leave
    m = exporter.pack(raw, "CSE05", "2026-04", keys["private"], out, keys["salt"], hash_notes=True)
    got = pd.read_csv(out / "cases.csv.gz", dtype=str)
    assert "analyst_email" not in got.columns
    assert not set(got.assignee_id.dropna()) & set(cases.assignee_id.dropna())           # identifiers replaced
    assert got.assignee_id.nunique() == cases.assignee_id.nunique()                      # one-to-one, so per-analyst analysis still works
    again = exporter.pseudonym(open(keys["salt"]).read().strip(), "CSE05", cases.assignee_id.iloc[0])
    assert again == got.assignee_id.iloc[0]                                              # stable across runs and periods
    ev0 = pd.read_csv(raw / "investigation_events.csv.gz", dtype=str).note_text.dropna()
    ev1 = pd.read_csv(out / "investigation_events.csv.gz", dtype=str).note_text.dropna()
    assert ev1.str.startswith("NOTE-").all() and 0 < ev1.nunique() <= ev0.nunique()
    assert exporter.verify_folder(out, keys["trust"])["status"] == "verified"
    assert {t["action"] for t in m["transformations"]} >= {"pseudonymised", "free_text_replaced_by_fingerprint", "dropped_columns_not_in_schema"}


def test_tampering_wrong_key_and_missing_key_are_distinguished(keys, tmp_path):
    out = tmp_path / "sub"; shutil.copytree(SRC, out)
    exporter.sign_folder(out, "CSE05", "2026-04", __import__("pathlib").Path(keys["private"]))
    assert exporter.verify_folder(out, keys["trust"])["status"] == "verified"
    assert exporter.verify_folder(out, tmp_path / "empty")["status"] == "unregistered_key"
    other = exporter.keygen(str(tmp_path / "other" / "CSE05")); (tmp_path / "t2").mkdir(); shutil.copy(other["public"], tmp_path / "t2" / "CSE05.pub.pem")
    assert exporter.verify_folder(out, tmp_path / "t2")["status"] == "signature_invalid"
    m = json.loads((out / "manifest.json").read_text()); m["period"] = "2026-05"; (out / "manifest.json").write_text(json.dumps(m))
    assert exporter.verify_folder(out, keys["trust"])["status"] == "signature_invalid"   # manifest edited, files untouched
    m["period"] = "2026-04"; (out / "manifest.json").write_text(json.dumps(m, indent=1, sort_keys=True))
    raw = gzip.open(out / "alerts.csv.gz").read(); (out / "alerts.csv.gz").write_bytes(gzip.compress(raw + b"\n"))
    r = exporter.verify_folder(out, keys["trust"]); assert r["status"] == "hash_mismatch" and "alerts" in r["detail"]


def test_ingest_records_provenance_and_penalises_tampering(keys, tmp_path, monkeypatch):
    from pathlib import Path
    wh = tmp_path / "wh"
    monkeypatch.setattr(common, "WAREHOUSE", wh); monkeypatch.setattr(ingest, "WAREHOUSE", wh)
    monkeypatch.setattr(exporter, "CONFIG", keys["dir"])                                  # trust dir = <keys dir>/trust
    sub = tmp_path / "CSE05" / "2026-04"; shutil.copytree(SRC, sub)
    exporter.sign_folder(sub, "CSE05", "2026-04", Path(keys["private"]))
    r = ingest.ingest_submission(sub, "CSE05", "2026-04")
    prov = pd.read_parquet(wh / "provenance" / "CSE05_2026-04.parquet").iloc[0]
    assert prov.status == "verified" and r["dq_score"] > .9
    assert ingest.ingest_submission(sub, "CSE05", "2026-04") is None                      # unchanged: skipped
    raw = gzip.open(sub / "dispositions.csv.gz").read(); (sub / "dispositions.csv.gz").write_bytes(gzip.compress(raw))
    r2 = ingest.ingest_submission(sub, "CSE05", "2026-04")                                # re-compressed file: hash differs from manifest
    assert pd.read_parquet(wh / "provenance" / "CSE05_2026-04.parquet").iloc[0].status == "hash_mismatch"
    assert r2["dq_score"] < r["dq_score"]
    issues = pd.read_parquet(wh / "dq_issues" / "CSE05_2026-04.parquet")
    assert (issues.check == "provenance_hash_mismatch").any()


# ---------------------------------------------------------------- API
@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from cyberlens.api.app import app
    return TestClient(app)


@ready
def test_sampling_api(client):
    d = client.get("/api/sampling?period=2026-09").json()
    assert len(d["entities"]) == 12 and all(e["sample_size"] > 0 for e in d["entities"])
    tight = client.get("/api/sampling?period=2026-09&p=0.01").json()
    assert tight["entities"][0]["sample_size"] > d["entities"][0]["sample_size"]          # smaller tolerable rate needs a bigger sample
    e = client.get("/api/sampling/CSE05?period=2026-09").json()
    assert len(e["cases"]) == e["sample_size"] and e["bound_if_clean"] < .06
    assert client.get("/api/sampling/CSE05/export.csv?period=2026-09").text.startswith("order,case_id")
    assert client.get("/api/sampling?p=0.9").status_code == 422
    assert client.get("/api/sampling/NOPE?period=2026-09").status_code == 404


@ready
def test_evidence_pack_is_self_contained_hashed_and_audited(client, tmp_path, monkeypatch):
    from cyberlens.api import reviews
    monkeypatch.setattr(reviews, "DB", tmp_path / "r.db"); monkeypatch.setattr(common, "WAREHOUSE", tmp_path / "wh")
    fid = client.get("/api/findings?status=corroborated&level=entity&limit=1").json()["items"][0]["finding_id"]
    r = client.get(f"/api/findings/{fid}/pack?examiner=tester")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "What would clear it" in r.text and "Pack SHA-256" in r.text and r.headers["x-pack-sha256"] in r.text
    assert "http://" not in r.text.replace("http://www.w3.org", "") and "<script" not in r.text      # fully offline and inert
    log = [json.loads(l) for l in (tmp_path / "wh" / "audit_log.jsonl").read_text().splitlines()]
    assert log[-1]["kind"] == "evidence_pack" and log[-1]["payload"]["pack_sha256"] == r.headers["x-pack-sha256"]
    assert client.get("/api/findings/FND-999999/pack").status_code == 404


@ready
def test_finding_and_data_quality_expose_new_fields(client):
    f = client.get("/api/findings?limit=1").json()["items"][0]["finding_id"]
    assert {"status_note", "counterfactuals", "would_clear", "look_next"} <= set(client.get(f"/api/findings/{f}").json()["resolution"])
    assert "provenance" in client.get("/api/data-quality").json()
    v = client.get("/api/validation").json()
    assert v["ablation"] and v["effort_to_recall"] and v["decoy"]["decoy_cases"] > 0
