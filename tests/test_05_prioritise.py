"""Step 5 tests — prioritisation, Supervisory Risk Indicator and review queues."""
import numpy as np, pandas as pd, pytest
from cyberlens.pipeline import common

W = common.WAREHOUSE
GT = common.ROOT / "data/ground_truth/injections.csv"
needs = pytest.mark.skipif(not (W / "review_queues.parquet").exists(), reason="run the prioritise step first")


@pytest.fixture(scope="module")
def F(): return pd.read_parquet(W / "scored_findings.parquet")


@pytest.fixture(scope="module")
def O(): return pd.read_parquet(W / "sri_overall.parquet")


@pytest.fixture(scope="module")
def Q(): return pd.read_parquet(W / "review_queues.parquet")


@pytest.fixture(scope="module")
def gt(): return pd.read_csv(GT)


def auc(pos, neg):
    return float(np.mean([(p > n) + .5 * (p == n) for p in pos for n in neg]))


@needs
def test_score_is_product_of_stored_factors(F):
    for c in ["f_impact", "f_strength", "f_corroboration", "f_persistence", "f_dq"]:
        assert F[c].between(0, 1.75).all(), c
    rebuilt = F.f_impact * F.f_strength * F.f_corroboration * F.f_persistence * F.f_dq / 1.75
    assert np.allclose(rebuilt, F.score) and F.score.between(0, 1).all()


@needs
def test_corroboration_orders_scores(F):
    m = F.groupby("status").score.median()
    assert m["corroborated"] > m["partially_corroborated"] > m["ambiguous"]
    assert m["contradictory"] < m["corroborated"]


@needs
def test_sri_bounded_and_complete(O):
    cap = pd.read_parquet(W / "sri_capability.parquet")
    assert len(cap) == 12 * 6 * 8 and cap.sri.between(0, 100).all()
    assert len(O) == 72 and O.sri_overall.between(0, 100).all()
    assert (O.groupby("period").rank_in_period.apply(lambda s: sorted(s) == list(range(1, 13)))).all()


@needs
def test_sri_separates_injected_from_clean_entity_periods(O, gt):
    g = gt[gt.expected_signals.notna()]; inj = set(zip(g.cse_id, g.period))
    lab = np.array([(c, p) in inj for c, p in zip(O.cse_id, O.period)])
    assert auc(O.sri_overall[lab].values, O.sri_overall[~lab].values) >= .85
    # the collection-outage month stands out against CSE12's own history
    c12 = O[O.cse_id == "CSE12"].set_index("period").sri_overall
    assert c12["2026-08"] == c12.max()


@needs
def test_queues_cover_four_levels_and_examiner_route(Q):
    assert {"entity", "control", "process", "alert_sample", "alert_sample_by_entity", "examiner_judgement"} <= set(Q["queue"])
    ej = Q[Q["queue"] == "examiner_judgement"]
    assert set(ej.status) <= {"ambiguous", "contradictory"} and "contradictory" in set(ej.status)
    main = Q[Q["queue"].isin(["control", "process", "alert_sample"])]
    assert set(main.status) <= {"corroborated", "partially_corroborated"}


@needs
def test_alert_sample_queue_beats_random_sampling(Q, gt):
    L = pd.read_parquet(W / "lifecycle", columns=["case_id", "period"])
    dec = set(gt[gt.injection_id == "DECOY-FASTAUTO"].target_id)
    inj = set(zip(gt[gt.target_type == "case"].target_id, gt[gt.target_type == "case"].period)) - {(t, p) for t, p in zip(gt.target_id, gt.period) if t in dec}
    q = Q[Q["queue"] == "alert_sample"]
    prec = np.mean([(t, p) in inj for t, p in zip(q.target_id, q.period)])
    base = np.mean([(t, p) in inj for t, p in zip(L.case_id, L.period)])          # random-sample hit rate
    assert prec >= .9 and prec / base > 20
    by = Q[Q["queue"] == "alert_sample_by_entity"]
    assert by.groupby("period").cse_id.nunique().min() >= 10                       # every examiner gets samples
