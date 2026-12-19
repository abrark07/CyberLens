"""Step 9 tests — tools that reduce validation circularity: blind-trial planning and the blind examiner review pack."""
import importlib.util, json, pathlib
import pandas as pd, pytest
from cyberlens.pipeline import common

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "validation" / f"{name}.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def test_blind_plans_avoid_development_targets_and_respect_ranges():
    bt = _load("blind_trial")
    p1, p2 = bt.plan(2026), bt.plan(2026)
    assert p1 == p2                                                     # reproducible from the seed
    assert bt.plan(2027) != p1
    for seed in range(2026, 2046):
        for inj in bt.plan(seed):
            rng, orig, elig, single = bt.TYPES[inj["id"]]
            assert inj["cse"][0] != orig and inj["cse"][0] in elig      # never the entity it was developed against
            assert all(1 <= p <= 6 for p in inj["periods"]) and (len(inj["periods"]) == 1) == single
            if rng: assert rng[0] <= inj["strength"] <= rng[1]
            else: assert "strength" not in inj


def test_kappa():
    br = _load("blind_review")
    assert br.kappa([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    assert abs(br.kappa([1, 1, 0, 0], [1, 0, 1, 0])) < 1e-9             # chance-level agreement


@pytest.mark.skipif(not (common.WAREHOUSE / "review_queues.parquet").exists(), reason="run the pipeline first")
def test_review_pack_hides_the_verdicts(tmp_path):
    br = _load("blind_review")
    out = tmp_path / "pack.csv"
    br.export("2026-09", 40, out, seed=7)
    P = pd.read_csv(out)
    key = json.loads(out.with_suffix(".key.json").read_text())["verdicts"]
    assert len(P) == 40 and set(P.case_id) == set(key)
    leaks = {"status", "score", "finding_id", "missing_stages", "capability", "why", "stratum"}
    assert not leaks & set(P.columns)                                  # examiners see raw facts only
    assert set(key.values()) == {"flagged", "needs_judgement", "not_flagged"}
    assert list(P["item"]) == list(range(1, 41)) and P.cse_id.nunique() > 3
