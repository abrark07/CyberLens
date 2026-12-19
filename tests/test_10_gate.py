"""Entity-level gate: one measurement is one dimension, standing vs new episodes, peer-relative dead-control rule."""
import pandas as pd, pytest
from cyberlens.pipeline import common
from cyberlens.pipeline.triangulate import add_trajectory, ROLL_BASIS, ROLLUP_Z, CONTEXT_Z

PERIODS = ["2026-04", "2026-05", "2026-06", "2026-07", "2026-08", "2026-09"]


def _ent(cse, cap, periods, status="corroborated"):
    return pd.DataFrame({"cse_id": cse, "capability": cap, "period": periods, "status": status})


def test_episode_present_from_the_start_is_standing():
    out = add_trajectory(_ent("C1", "IR", PERIODS[:5]), PERIODS)
    assert set(out.trajectory) == {"standing"} and set(out.episode_periods) == {5}


def test_episode_that_starts_later_is_new():
    out = add_trajectory(_ent("C1", "IR", PERIODS[3:]), PERIODS)
    assert set(out.trajectory) == {"new"} and out.episode_id.nunique() == 1


def test_gap_splits_episodes_and_short_run_from_start_is_emerging():
    out = add_trajectory(_ent("C1", "IR", [PERIODS[0], PERIODS[1], PERIODS[3], PERIODS[4]]), PERIODS)
    assert out.episode_id.nunique() == 2
    assert out.groupby("episode_id").trajectory.first().sort_index().tolist() == ["emerging", "new"]


def test_entity_gate_is_stricter_than_case_context():
    assert ROLLUP_Z > CONTEXT_Z                       # an entity is judged on peer evidence alone; a case has its own evidence
    assert ROLL_BASIS["EG10"] == "esc_ack"            # the 'systemic volume' item reuses this basis: same records, one dimension


FND = common.WAREHOUSE / "findings.parquet"
needs = pytest.mark.skipif(not FND.exists(), reason="run the pipeline first")


@needs
def test_dead_control_is_found_in_every_injected_month():
    S = pd.read_parquet(common.WAREHOUSE / "signals.parquet", columns=["signal_id", "cse_id", "period", "target_id"])
    e = S[(S.signal_id == "EG06") & (S.cse_id == "CSE07")]
    assert e.period.nunique() >= 5


@needs
def test_findings_carry_episode_fields():
    F = pd.read_parquet(FND)
    ent = F[(F.level == "entity") & (F.status == "corroborated")]
    assert ent.episode_id.notna().all() and ent.trajectory.isin(["standing", "new", "emerging"]).all()
