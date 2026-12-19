"""Step 4 tests — evidence triangulation (Anomaly != Finding)."""
import json
import pandas as pd, pytest
from cyberlens.pipeline import common
from cyberlens.pipeline.triangulate import status_of, basis_of

FND = common.WAREHOUSE / "findings.parquet"
GT = common.ROOT / "data/ground_truth/injections.csv"
needs = pytest.mark.skipif(not FND.exists() or not GT.exists(), reason="run the triangulation step first")
STATUSES = {"corroborated", "partially_corroborated", "ambiguous", "contradictory"}


def test_status_rules():
    assert status_of(3, 0, 1.0) == "corroborated"
    assert status_of(2, 0, 1.0) == "partially_corroborated"
    assert status_of(1, 0, 1.0) == "ambiguous"
    assert status_of(4, 0, 0.4) == "ambiguous"          # poor data quality caps confidence
    assert status_of(3, 1, 1.0) == "contradictory"


def test_correlated_signals_share_a_basis():
    assert basis_of("NS06") == basis_of("PD01", "crit_coverage")
    assert basis_of("NS04") == basis_of("PD01", "esc_coverage")
    assert basis_of("AN03", "fast_close_rate") != basis_of("PD01", "fast_close_rate")   # change-over-time is a different comparison


@pytest.fixture(scope="module")
def F():
    return pd.read_parquet(FND)


@pytest.fixture(scope="module")
def gt():
    return pd.read_csv(GT)


def statuses(F, gt, inj, ttype):
    t = gt[(gt.injection_id == inj) & (gt.target_type == ttype)]
    k = set(zip(t.target_id.astype(str), t.period))
    x = F[F.level == ttype]
    return x[[(a, b) in k for a, b in zip(x.target_id, x.period)]].status, len(k)


@needs
def test_findings_well_formed(F):
    assert F.finding_id.is_unique and F.status.isin(STATUSES).all()
    assert F.capability.notna().all() and F.rationale.str.len().gt(20).all()
    ent = F[F.level == "entity"]
    for r in ent.itertuples():                              # entity status must follow the rule from its counted dims
        assert r.status == status_of(r.n_supporting_dims, r.n_contradicting_dims, r.dq_score)
        ev = [e for e in json.loads(r.evidence) if e["counted"] and e["polarity"] > 0]
        by_basis = {}
        for e in ev: by_basis.setdefault(e["basis"], set()).add(e["dimension"])
        assert all(len(d) == 1 for d in by_basis.values()), r.finding_id     # one basis -> one dimension


@needs
def test_decoy_automation_is_contradictory_not_a_finding(F, gt):
    s, n = statuses(F, gt, "DECOY-FASTAUTO", "case")
    assert len(s) == n and (s == "contradictory").all()
    ent = F[(F.level == "entity") & (F.status == "contradictory")]
    assert set(ent.cse_id) == {"CSE04"} and set(ent.capability) <= {"INV", "OD"}


@needs
def test_injected_targets_are_corroborated(F, gt):
    for inj, tt, min_corr in [("INJ-FASTCLOSE", "case", .95), ("INJ-TEMPLATE", "analyst", .75), ("INJ-BULK", "analyst", 1.0),
                              ("INJ-DEADCTRL", "control", .8), ("INJ-REPEAT", "asset", .8), ("INJ-SILENT", "asset", .6)]:
        s, n = statuses(F, gt, inj, tt)
        assert (s == "corroborated").sum() / n >= min_corr, (inj, s.value_counts().to_dict())
    for inj, tt in [("INJ-NOESC", "case"), ("INJ-ESCNORESP", "case")]:
        s, n = statuses(F, gt, inj, tt)
        assert s.isin(["corroborated", "partially_corroborated"]).mean() >= .99, inj


@needs
def test_isolated_case_anomalies_rarely_become_findings(F, gt):
    inj = set(gt.target_id.astype(str))
    organic = F[(F.level == "case") & ~F.target_id.isin(inj)]
    assert (organic.status == "corroborated").mean() < .02          # anomaly != finding
    assert (organic.status == "ambiguous").mean() > .6


@needs
def test_entity_findings_concentrate_on_injected_entity_periods(F, gt):
    g = gt[gt.expected_signals.notna()]
    inj = set(zip(g.cse_id, g.period))
    ent = F[(F.level == "entity") & (F.status == "corroborated")]
    ep = set(zip(ent.cse_id, ent.period))
    assert len(ep & inj) / len(ep) >= .95                           # precision at entity-period level
    reach = F[(F.level == "entity") & F.status.isin(["corroborated", "partially_corroborated"])]
    # injected entity-periods that reach review. The first month of a weakness that is already present at the start of the
    # record cannot show persistence, and one measurement cannot count as two independent dimensions, so it can only be
    # partially corroborated at best: 4 of 50 entity-months are missed on that ground, which is the price of the stricter gate
    assert len(set(zip(reach.cse_id, reach.period)) & inj) / len(inj) >= .90
