"""Blind trials: does CyberLens find weaknesses it was never tuned on, and how often does it raise alarms on clean data?

The main validation (docs/VALIDATION.md) scores CyberLens against the weaknesses its authors planted, at the strengths
and in the entities the detectors were developed against. That is circular. This script reduces the circularity:

  null trial     the same real GUIDE + ServiceNow corpus with NO weaknesses planted. Every corroborated finding is either
                 a genuine pattern in the real data or a false alarm, so this bounds the false-alarm load.
  blind trials   each trial draws a fresh random plan: every weakness type goes to a randomly chosen entity (never the
                 one it was developed against), starting in a random month, at a random strength spanning
                 "barely there" to "blatant". Detector thresholds are frozen: config/signals.yaml is not touched.

Results are written to docs/BLIND_TRIAL.md and docs/blind_trial.json. The plans and seeds are recorded so anyone can
re-run the exact trials. Needs data/interim/ (see "Build the evaluation corpus" in the README).

usage:  python scripts/validation/blind_trial.py --trials 6 --seed 2026
"""
from __future__ import annotations
import argparse, json, os, pathlib, shutil, subprocess, sys, tempfile, time
import numpy as np, pandas as pd, yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
CSES = [f"CSE{i:02d}" for i in range(1, 13)]
OT = ["CSE01", "CSE02", "CSE03", "CSE10", "CSE11", "CSE12"]
# type -> (strength range or None for all-or-nothing, the entity it was developed against, eligible entities, single period?)
TYPES = {
    "INJ-NOESC":     ((0.15, 1.0), "CSE09", CSES, False),
    "INJ-FASTCLOSE": ((0.03, 0.35), "CSE03", CSES, False),
    "INJ-SILENT":    ((0.10, 0.60), "CSE01", OT, False),
    "INJ-KPI-LIE":   ((0.15, 1.0), "CSE03", CSES, False),
    "INJ-DEADCTRL":  ((0.20, 0.90), "CSE07", CSES, False),
    "INJ-DROP":      ((0.30, 0.80), "CSE12", CSES, True),
    "INJ-ESCNORESP": ((0.05, 0.50), "CSE02", CSES, False),
    "INJ-NOTACTIC":  (None, "CSE10", CSES, False),
    "INJ-TEMPLATE":  (None, "CSE05", CSES, False),
    "INJ-REPEAT":    (None, "CSE08", CSES, False),
    "INJ-BULK":      (None, "CSE06", CSES, True),
}


def plan(seed: int) -> list[dict]:
    rng = np.random.default_rng(seed)
    base = {i["id"]: i for i in yaml.safe_load(open(ROOT / "config/corpus.yaml"))["injections"]}
    out = []
    for t, (rngs, orig, elig, single) in TYPES.items():
        cse = str(rng.choice([c for c in elig if c != orig and not (t == "INJ-KPI-LIE" and c == "CSE11")]))
        periods = [int(rng.integers(2, 7))] if single else list(range(int(rng.integers(1, 5)), 7))
        inj = {"id": t, "expect": base[t]["expect"], "target": base[t]["target"], "cse": [cse], "periods": periods}
        if rngs: inj["strength"] = round(float(rng.uniform(*rngs)), 3)
        out.append(inj)
    return out


def run(cmd, env):
    r = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(f"{' '.join(cmd)} failed:\n{r.stderr[-2000:]}")
    return r.stdout


def trial(name: str, injections: list[dict], work: pathlib.Path) -> dict:
    d = work / name; d.mkdir(parents=True, exist_ok=True)
    (d / "plan.yaml").write_text(yaml.safe_dump({"injections": injections}, sort_keys=False))
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONWARNINGS": "ignore",
           "CYBERLENS_INJECTIONS": str(d / "plan.yaml"), "CYBERLENS_CORPUS_OUT": str(d),
           "CYBERLENS_SUBMISSIONS": str(d / "submissions"), "CYBERLENS_WAREHOUSE": str(d / "warehouse")}
    t0 = time.time()
    run([sys.executable, "src/cyberlens/build_corpus.py", "--force"], env)
    run([sys.executable, "-m", "cyberlens.run", "--to", "sampling"], env)     # 'validate' would score against the real answer key
    res = json.loads(run([sys.executable, __file__, "--score", str(d)], env).strip().splitlines()[-1])
    res.update(name=name, plan=injections, seconds=round(time.time() - t0))
    print(f"{name}: {res['summary']}  ({res['seconds']}s)", flush=True)
    return res


def score(d: pathlib.Path) -> dict:
    """Runs in a subprocess whose CYBERLENS_WAREHOUSE points at the trial."""
    sys.path.insert(0, str(ROOT / "src"))
    from cyberlens.pipeline import validate as V
    _, F, O, feat, L, S = V.load()
    gts = sorted((d / "ground_truth").glob("gt_*.csv"))
    gt = pd.concat([pd.read_csv(f) for f in gts]) if gts else pd.DataFrame(columns=["injection_id", "cse_id", "period", "target_type", "target_id", "expected_signals"])
    gt = gt[gt.injection_id != "DECOY-FASTAUTO"]
    ent = F[F.level == "entity"]
    weak = set(zip(gt.cse_id, gt.period))
    clean_ent = ent[[(c, p) not in weak for c, p in zip(ent.cse_id, ent.period)]]
    n_clean_ep = len({(c, p) for c, p in zip(O.cse_id, O.period)} - weak)
    out = {"entity_periods": int(len(O)), "clean_entity_periods": n_clean_ep,
           "corroborated_entity_findings_on_clean": int((clean_ent.status == "corroborated").sum()),
           "actionable_entity_findings_on_clean": int(clean_ent.status.isin(["corroborated", "partially_corroborated"]).sum()),
           "clean_entity_periods_with_a_corroborated_finding": int(clean_ent[clean_ent.status == "corroborated"][["cse_id", "period"]].drop_duplicates().shape[0]),
           "corroborated_case_findings": int(((F.level == "case") & (F.status == "corroborated")).sum())}
    cc = clean_ent[clean_ent.status == "corroborated"]
    if "episode_id" in cc:
        ep = cc.drop_duplicates("episode_id")
        out.update(clean_episodes=int(len(ep)), clean_episodes_standing=int((ep.trajectory == "standing").sum()),
                   clean_episodes_new=int((ep.trajectory != "standing").sum()), clean_entities_affected=int(cc.cse_id.nunique()))
    if len(gt):
        W = V.weakness_table(gt, F, S)
        W["reached_review"] = W.corroborated + W.partially_corroborated
        out["weaknesses"] = W[["injection", "cses", "target_level", "targets", "detected_by_a_signal", "corroborated", "reached_review"]].to_dict("records")
        er, _ = V.entity_ranking(gt.assign(expected_signals=gt.expected_signals.fillna("x")), O, feat)
        out["entity_auc"] = er["cyberlens_sri"]["auc"]; out["entity_hit_at_3"] = er["cyberlens_sri"]["hit_at_3"]
        out["kpi_reported_auc"] = er["kpi_dashboard_reported"]["auc"]
        out["summary"] = (f"AUC {out['entity_auc']:.2f}, weaknesses reaching review (median share of targets) "
                          f"{W.groupby('injection').reached_review.max().median():.0%}, corroborated entity findings on clean entity-months "
                          f"{out['corroborated_entity_findings_on_clean']} in {n_clean_ep}")
    else:
        out["summary"] = (f"null corpus: {out['corroborated_entity_findings_on_clean']} corroborated entity findings in "
                          f"{n_clean_ep} entity-months; {out['corroborated_case_findings']} corroborated case findings")
    print(json.dumps(out, default=float))


def report(results: list[dict], seed: int):
    null = next((r for r in results if r["name"] == "null"), None)
    blind = [r for r in results if r["name"] != "null"]
    rows = []
    for r in blind:
        st = {i["id"]: i for i in r["plan"]}
        best = {}
        for w in r["weaknesses"]:                       # per weakness: the best-detected target level
            if w["reached_review"] >= best.get(w["injection"], {}).get("reached_review", -1): best[w["injection"]] = w
        for inj, w in best.items():
            rows.append({"trial": r["name"], "weakness": inj, "entity": st[inj]["cse"][0], "strength": st[inj].get("strength"),
                         "periods": len(st[inj]["periods"]), "level": w["target_level"], "targets": w["targets"],
                         "signalled": w["detected_by_a_signal"], "reached_review": w["reached_review"]})
    D = pd.DataFrame(rows)
    planted = {(r["name"], i["id"]) for r in blind for i in r["plan"]}
    missing = sorted(planted - set(zip(D.trial, D.weakness)))          # plan entries that produced no target (e.g. no eligible asset)
    D["found"] = D.reached_review >= 0.5
    per_type = D.groupby("weakness").agg(instances=("found", "size"), found=("found", "sum"), median_reached=("reached_review", "median")).reset_index()

    def band(s):
        if pd.isna(s): return "all-or-nothing"
        return "weak (bottom third of range)" if s < .34 else ("moderate" if s < .67 else "strong")
    D["rel"] = [((s - TYPES[w][0][0]) / (TYPES[w][0][1] - TYPES[w][0][0])) if TYPES[w][0] else np.nan for w, s in zip(D.weakness, D.strength)]
    D["band"] = D.rel.map(band)
    by_band = D.groupby("band").found.agg(["size", "sum", "mean"]).reset_index()

    auc = [r["entity_auc"] for r in blind]
    L = ["# Blind trials and null corpus", "",
         f"Generated by `scripts/validation/blind_trial.py --seed {seed}`. Detector thresholds were frozen; the plans below were drawn",
         "at random before scoring. Each weakness type went to an entity it was never developed against, at a random strength.", "",
         *([] if null is None else ["## Null corpus: the real data with nothing planted", "",
         f"- {null['corroborated_entity_findings_on_clean']} corroborated entity-level findings across {null['clean_entity_periods']} entity-months "
         f"({null['clean_entity_periods_with_a_corroborated_finding']} entity-months affected).",
         f"- {null['corroborated_case_findings']:,} corroborated case-level findings across all entities and months.",
         *([] if "clean_episodes" not in null else [
             f"- Grouped into episodes (consecutive months for one entity and capability): **{null['clean_episodes']} episodes in "
             f"{null['clean_entities_affected']} of 12 entities** ({null['clean_episodes_standing']} standing since the first month, "
             f"{null['clean_episodes_new']} new or emerging). An examiner reviews an episode once, not once per month."]),
         "- Each pseudo-entity is a real organisation's telemetry (Microsoft GUIDE), so persistent differences between them are",
         "  real. Whether such a difference is a supervisory weakness or a structural trait (estate, sector, size) needs an examiner:",
         "  these findings are an upper bound on false-alarm load, not proven errors. Standing episodes are labelled as such.", ""]),
         f"## Blind trials ({len(blind)} random plans, {len(D)} planted weaknesses)", "",
         f"- Entity ranking AUC (weak vs clean entity-months): median {np.median(auc):.2f}, range {min(auc):.2f}–{max(auc):.2f}."
         f" Self-reported-KPI dashboard: median {np.median([r['kpi_reported_auc'] for r in blind]):.2f}.",
         f"- Weaknesses that reached a review queue (≥50% of their targets corroborated or partially corroborated): "
         f"**{int(D.found.sum())} of {len(D)} ({D.found.mean():.0%})**.", "",
         "| Weakness type | Planted | Found | Median share of targets reaching review |", "|---|---|---|---|"]
    for r in per_type.itertuples():
        L.append(f"| {r.weakness} | {r.instances} | {r.found} | {r.median_reached:.0%} |")
    L += ["", "By planted strength (position within each type's range):", "", "| Strength | Planted | Found | Rate |", "|---|---|---|---|"]
    for b, r in by_band.set_index("band").iterrows():
        L.append(f"| {b} | {int(r['size'])} | {int(r['sum'])} | {r['mean']:.0%} |")
    L += ["", "Corroborated entity findings on the clean entities of each blind trial (false-alarm check):", "",
          "| Trial | Clean entity-months | Corroborated entity findings there | AUC |", "|---|---|---|---|"]
    for r in blind:
        L.append(f"| {r['name']} | {r['clean_entity_periods']} | {r['corroborated_entity_findings_on_clean']} | {r['entity_auc']:.2f} |")
    if missing: L += ["", "Plan entries that produced no target (e.g. the chosen entity had no eligible assets): " + ", ".join(f"{t}/{i}" for t, i in missing)]
    L += ["", "## Every planted weakness", "", "| Trial | Weakness | Entity | Strength | Months | Level | Targets | Signalled | Reached review |", "|---|---|---|---|---|---|---|---|---|"]
    for r in D.sort_values(["weakness", "strength"]).itertuples():
        L.append(f"| {r.trial} | {r.weakness} | {r.entity} | {'—' if pd.isna(r.strength) else f'{r.strength:.2f}'} | {r.periods} | {r.level} | {r.targets} | {r.signalled:.0%} | {r.reached_review:.0%} |")
    L += ["", "## What this does and does not show", "",
          "- It removes two sources of circularity: the entity and the strength of each weakness were not chosen by the people who",
          "  tuned the detectors, and thresholds were not adjusted after seeing the results.",
          "- It does not remove the third: the weakness *types* and their simulation were still written by the same team.",
          "  Only a review by independent examiners on real submissions can remove that (see `scripts/validation/blind_review.py`).",
          "- Weak plants that are missed are expected: a weakness affecting 3% of cases may be indistinguishable from normal",
          "  variation at peer level. The strength table shows where the detection limit lies."]
    (ROOT / "docs/BLIND_TRIAL.md").write_text("\n".join(L) + "\n")
    bands = {b: {"planted": int(r["size"]), "found": int(r["sum"])} for b, r in by_band.set_index("band").iterrows()}
    summary = {"trials": len(blind), "planted": int(len(D)), "found": int(D.found.sum()), "by_strength": bands,
               "auc_median": float(np.median(auc)), "auc_min": float(min(auc)), "auc_max": float(max(auc)),
               "null_corroborated_entity_findings": None if null is None else null["corroborated_entity_findings_on_clean"],
               "null_entity_periods": None if null is None else null["clean_entity_periods"],
               "null_episodes": None if null is None else null.get("clean_episodes"),
               "null_episodes_standing": None if null is None else null.get("clean_episodes_standing"),
               "null_entities_affected": None if null is None else null.get("clean_entities_affected")}
    (ROOT / "docs/blind_trial.json").write_text(json.dumps({"seed": seed, "summary": summary, "results": results}, indent=1, default=float))
    print("\n".join(L[:30]))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--trials", type=int, default=6); ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--work"); ap.add_argument("--score"); ap.add_argument("--skip-null", action="store_true")
    ap.add_argument("--report-only", action="store_true", help="re-score trials already built in --work")
    a = ap.parse_args()
    if a.score: return score(pathlib.Path(a.score))
    if not (ROOT / "data/interim/guide_alerts_selected.parquet").exists():
        sys.exit("data/interim/ is missing: build it first (README, 'Build the evaluation corpus').")
    work = pathlib.Path(a.work or tempfile.mkdtemp(prefix="cl_blind_"))
    if a.report_only:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONWARNINGS": "ignore"}
        results = []
        for d in sorted(work.iterdir(), key=lambda p: (p.name != "null", p.name)):
            r = json.loads(run([sys.executable, __file__, "--score", str(d)], {**env, "CYBERLENS_WAREHOUSE": str(d / "warehouse")}).strip().splitlines()[-1])
            r.update(name=d.name, plan=yaml.safe_load((d / "plan.yaml").read_text())["injections"], seconds=None); results.append(r)
        return report(results, a.seed)
    results = [] if a.skip_null else [trial("null", [], work)]
    for k in range(a.trials):
        results.append(trial(f"T{k + 1}", plan(a.seed + k), work))
    report(results, a.seed)
    if not a.work: shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
