"""Step 1 tests — ingest & quality gate."""
import json, shutil, pathlib
import pandas as pd, pytest
from cyberlens.pipeline import common, ingest

SRC = common.SUBMISSIONS / "CSE05" / "2026-04"


@pytest.fixture
def wh(tmp_path, monkeypatch):
    w = tmp_path / "warehouse"
    monkeypatch.setattr(common, "WAREHOUSE", w); monkeypatch.setattr(ingest, "WAREHOUSE", w)
    return w


def copy_sub(tmp_path, name="CSE05", period="2026-04"):
    d = tmp_path / "subs" / name / period; d.mkdir(parents=True)
    for f in SRC.iterdir():
        if not f.name.startswith("manifest"): shutil.copy(f, d / f.name)      # raw, unsigned export; signing is tested in step 8
    return d


def issues(wh, cse="CSE05", period="2026-04"):
    return pd.read_parquet(wh / "dq_issues" / f"{cse}_{period}.parquet")


def test_clean_submission_passes(tmp_path, wh):
    d = copy_sub(tmp_path)
    r = ingest.ingest_submission(d, "CSE05", "2026-04")
    assert r["dq_score"] >= 0.99
    iss = issues(wh)
    assert (iss.severity != "error").all(), iss[iss.severity == "error"]
    for tb in common.TABLES:
        raw = pd.read_csv(d / f"{tb}.csv.gz")
        typed = pd.read_parquet(wh / tb / "CSE05_2026-04.parquet")
        assert len(raw) == len(typed), tb
    al = pd.read_parquet(wh / "alerts" / "CSE05_2026-04.parquet")
    assert pd.api.types.is_datetime64_any_dtype(al.created_at)
    assert set(al.columns) >= {"cse_id", "period", "alert_id", "severity"}


def test_corruptions_are_detected(tmp_path, wh):
    d = copy_sub(tmp_path)
    al = pd.read_csv(d / "alerts.csv.gz").drop(columns=["severity"])
    al.loc[:9, "case_id"] = "CSE05-CAS-NOPE"                 # orphan FKs
    al.to_csv(d / "alerts.csv.gz", index=False)
    cs = pd.read_csv(d / "cases.csv.gz")
    cs.loc[0, "priority"] = "P9"                              # enum violation
    cs.loc[1, "opened_at"] = "not-a-date"                     # parse failure
    cs = pd.concat([cs, cs.iloc[[5]]])                        # duplicate key
    cs.to_csv(d / "cases.csv.gz", index=False)
    (d / "escalations.csv.gz").unlink()                       # missing table
    r = ingest.ingest_submission(d, "CSE05", "2026-04")
    got = set(zip(issues(wh).check, issues(wh).table))
    for exp in [("missing_columns", "alerts"), ("orphan_fk", "alerts"), ("enum_violation", "cases"),
                ("type_parse_failure", "cases"), ("duplicate_key", "cases"), ("missing_table", "escalations")]:
        assert exp in got, exp
    assert r["dq_score"] < 0.5


def test_json_and_jsonl_supported(tmp_path, wh):
    d = copy_sub(tmp_path)
    cs = pd.read_csv(d / "cases.csv.gz"); (d / "cases.csv.gz").unlink()
    cs.to_json(d / "cases.jsonl", orient="records", lines=True)
    ev = pd.read_csv(d / "escalations.csv.gz"); (d / "escalations.csv.gz").unlink()
    ev.to_json(d / "escalations.json", orient="records")
    r = ingest.ingest_submission(d, "CSE05", "2026-04")
    assert r["dq_score"] >= 0.99
    assert len(pd.read_parquet(wh / "cases" / "CSE05_2026-04.parquet")) == len(cs)


def test_incremental_and_audit_chain(tmp_path, wh):
    d = copy_sub(tmp_path)
    assert ingest.ingest_submission(d, "CSE05", "2026-04") is not None
    assert ingest.ingest_submission(d, "CSE05", "2026-04") is None          # unchanged -> skipped
    pr = pd.read_csv(d / "cse_profile.csv.gz"); pr.loc[0, "analyst_headcount"] = 99
    pr.to_csv(d / "cse_profile.csv.gz", index=False)
    assert ingest.ingest_submission(d, "CSE05", "2026-04") is not None      # changed -> re-ingested
    ok, n = common.verify_audit_log(wh / "audit_log.jsonl"); assert ok and n == 2
    lines = (wh / "audit_log.jsonl").read_text().splitlines()
    rec = json.loads(lines[0]); rec["payload"]["dq_score"] = 0.1; lines[0] = json.dumps(rec)
    (wh / "audit_log.jsonl").write_text("\n".join(lines) + "\n")
    assert common.verify_audit_log(wh / "audit_log.jsonl")[0] is False      # tampering detected


@pytest.mark.skipif(not (common.WAREHOUSE / "dq_score").exists(), reason="run the ingest step first")
def test_full_corpus_ingested_cleanly():
    sc = pd.read_parquet(common.WAREHOUSE / "dq_score")
    assert len(sc) == 72                                    # 12 CSEs x 6 periods
    assert sc.dq_score.min() >= 0.95, sc.sort_values("dq_score").head()
    assert sc.n_errors.sum() == 0
    man = pd.read_parquet(common.WAREHOUSE / "manifest")
    assert man.sha256.notna().all() and len(man) == 72 * 8
    al = pd.read_parquet(common.WAREHOUSE / "alerts", columns=["alert_id"])
    assert len(al) == man[man.table == "alerts"].record_count.sum()
    assert common.verify_audit_log()[0]
