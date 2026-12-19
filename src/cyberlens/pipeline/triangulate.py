"""Pipeline step 4 — Evidence triangulation (Anomaly != Finding).

Signals are grouped into FINDINGS and each finding is assessed across independent evidence
dimensions (process, lifecycle, peer, temporal, coverage, declared, data_quality):

  * Entity x capability findings (one per CSE, period, capability): built from entity-level signals,
    and from case/asset/analyst/control signals ROLLED UP — an atomic signal family only counts
    for an entity when its rate there stands out against peers (otherwise ubiquitous low-level noise
    would corroborate everything). Persistence over consecutive periods adds the temporal dimension.
  * Target findings (case, asset, analyst, control): the target's own signals plus explicit
    corroboration / contradiction checks against the reconstructed lifecycle, target persistence,
    and the peer evidence of the same signal family at the target's entity.

Status (config/signals.yaml -> triangulation):
  corroborated (>=3 supporting dims, no contradiction) | partially_corroborated (2) |
  ambiguous (1, or low data quality) | contradictory (support AND contradiction)

usage:  python -m cyberlens.pipeline.triangulate
"""
from __future__ import annotations
import argparse, json, sys
import numpy as np, pandas as pd
from .common import WAREHOUSE, load_yaml, log_event
from .signals import robust_z, META

CAP_NAMES = load_yaml("signals.yaml")["capabilities"]
MIN_CAP_W = 0.5
import os
# a roll-up is one of ~1,800 entity x month x signal-family comparisons per corpus: z=4 is roughly a Bonferroni-corrected 5% level
ROLLUP_Z = float(os.environ.get("CYBERLENS_ROLLUP_Z", "4.0"))       # entity-level findings: the entity itself is the subject
CONTEXT_Z = 2.5     # peer context attached to an individual case / asset / control, which has its own evidence to corroborate
DQ_MIN = 0.6
# KPI -> (capabilities, bad direction) used to map PD01 / AN03 / AN04 deviations onto capabilities
KPI_CAP = {"fast_close_rate": (["INV", "OD"], +1), "sla_compliance": (["GOV"], -1), "esc_coverage": (["ESC"], -1),
           "inv_missing_rate": (["INV"], +1), "resp_missing_rate": (["IR"], +1), "crit_coverage": (["TD", "SO"], -1),
           "mttd_obs": (["SO"], +1), "mttr_obs": (["IR"], +1), "alerts_per_asset": (["TD", "SO"], -1), "fp_rate": (["TD"], +1),
           "root_cause_rate": (["IR", "CR"], -1), "deep_inv_rate": (["INV"], -1), "unacked_share": (["SO", "OD"], +1),
           "sla_bunching": (["GOV", "OD"], +1), "n_alerts": (["SO", "TD"], -1), "cases_per_analyst_day": (["OD", "SO"], +1),
           "events_per_case": (["INV"], -1)}
# Evidence basis = the underlying measurement. One basis may support only ONE dimension of a finding
# (correlated-signal control: e.g. NS06 OT coverage and PD01 crit_coverage are the same fact).
SIGNAL_BASIS = {"NS06": "crit_coverage", "NS04": "esc_coverage", "EG07": "sla_bunching", "NS05": "alerts_per_asset",
                "NS07": "collection_gaps", "NS02": "alert_categories", "EG08": "declared_kpis", "AN01": "multivariate", "EG12": "triage_consistency"}
ROLL_BASIS = {"EG02": "fast_close_rate", "EG03": "esc_coverage", "EG11": "resp_missing_rate", "EG01": "inv_missing_rate", "EG10": "esc_ack",
              "NS01": "silent_assets", "EG05": "repeat_unresolved", "EG04": "note_diversity", "EG09": "bulk_closure", "AN02": "analyst_outlier",
              "EG06": "control_monitoring", "NS03": "inv_records"}
KPI_FAMILY = {"crit_coverage": "crit_coverage", "esc_coverage": "esc_coverage", "sla_bunching": "sla_bunching", "fast_close_rate": "fast_close_rate",
              "resp_missing_rate": "resp_missing_rate", "inv_missing_rate": "inv_missing_rate", "alerts_per_asset": "alerts_per_asset",
              "n_alerts": "alerts_per_asset"}


def basis_of(sid, kpi=None):
    if sid in ("PD01", "AN04"): return KPI_FAMILY.get(kpi, kpi or sid)
    if sid == "AN03": return "trend:" + KPI_FAMILY.get(kpi, kpi or "")
    return SIGNAL_BASIS.get(sid, sid)


DENOM = {"case": "n_closed", "asset": "n_monitored_assets", "analyst": "n_analysts", "control": "n_controls"}


def caps_of(row) -> list[str]:
    """Capabilities a signal row informs (KPI-aware for peer/anomaly signals; only 'bad' direction counts)."""
    ev = json.loads(row["evidence"]) if isinstance(row["evidence"], str) else {}
    kpi = row.get("kpi") if isinstance(row.get("kpi"), str) else None
    if kpi in KPI_CAP:
        caps, bad = KPI_CAP[kpi]
        z = ev.get("z", ev.get("effect"))
        if z is None and "after" in ev: z = ev["after"] - ev["before"]
        if z is None and "value" in ev and "typical" in ev: z = ev["value"] - ev["typical"]
        return caps if (z is None or np.sign(z) == bad) else []
    return [c for c, w in json.loads(row["capabilities"]).items() if w >= MIN_CAP_W]


def status_of(n_sup: int, n_con: int, dq: float) -> str:
    if n_sup and n_con: return "contradictory"
    if dq < DQ_MIN or n_sup <= 1: return "ambiguous"
    return "corroborated" if n_sup >= 3 else "partially_corroborated"


def denominators(L: pd.DataFrame, F: pd.DataFrame) -> pd.DataFrame:
    """Eligible population per signal family and entity-period (the base its rate is measured against)."""
    c = L[L.has_closure]; k = ["cse_id", "period"]
    D = pd.DataFrame({
        "EG01": c[c.severity.isin(["medium", "high", "critical"])].groupby(k).size(),
        "EG02": c[c.priority.isin(["P1", "P2", "P3"])].groupby(k).size(),
        "EG03": c[c.escalation_expected].groupby(k).size(),
        "EG10": L[L.has_escalation].groupby(k).size(),
        "EG11": c[c.response_expected].groupby(k).size(),
        "NS03": c[c.disposition.isin(["true_positive", "benign_positive"])].groupby(k).size()})
    D = D.join(F.set_index(k)[["n_crit_monitored", "n_monitored_assets", "n_analysts", "n_controls"]])
    D["NS01"] = D.n_crit_monitored; D["EG05"] = D.n_monitored_assets
    for sid in ["EG04", "EG09", "AN02"]: D[sid] = D.n_analysts
    D["EG06"] = D.n_controls
    return D.fillna(0)


def explained_fast(S: pd.DataFrame, L: pd.DataFrame) -> set:
    """Fast closures fully explained by documented automation (investigation + response recorded)."""
    f = S[S.signal_id == "EG02"][["target_id"]].merge(L, left_on="target_id", right_on="case_id")
    m = f.automated & (f.n_deep_investigative >= 1) & (f.has_response | f.disposition.ne("true_positive"))
    return set(f[m].case_id)


def rollups(S: pd.DataFrame, F: pd.DataFrame, L: pd.DataFrame, expl: set) -> pd.DataFrame:
    """Rate of each atomic signal family per entity-period vs peers -> significant roll-ups."""
    at = S[(S.target_type != "entity") & ~((S.signal_id == "EG02") & S.target_id.isin(expl))]
    cnt = at.groupby(["cse_id", "period", "signal_id"]).agg(n=("target_id", "nunique"), strength=("strength", "mean")).reset_index()
    D = denominators(L, F)
    full = (F[["cse_id", "period"]].assign(k=1).merge(pd.DataFrame({"signal_id": cnt.signal_id.unique(), "k": 1}), on="k").drop(columns="k")
            .merge(cnt, on=["cse_id", "period", "signal_id"], how="left"))
    full["n"] = full.n.fillna(0)
    full["denom"] = [D.at[(c, p), sid] if sid in D.columns else 1 for c, p, sid in zip(full.cse_id, full.period, full.signal_id)]
    full["rate"] = full.n / full.denom.clip(lower=1)
    out = []
    for (per, sid), g in full.groupby(["period", "signal_id"]):
        for r in g.itertuples():
            ref = g[g.cse_id != r.cse_id].rate
            z = float(robust_z(pd.Series([r.rate]), ref).iloc[0]); med = float(ref.median())
            sig = r.n > 0 and z > CONTEXT_Z and (r.rate > 1.5 * med or z > 6)
            out.append({"cse_id": r.cse_id, "period": per, "signal_id": sid, "n": int(r.n), "denominator": int(r.denom), "rate": r.rate,
                        "peer_median": med, "z": z, "significant": bool(sig), "entity_significant": bool(sig and z > ROLLUP_Z),
                        "strength": float(np.clip(.3 + z / 10, .3, 1)) if sig else 0.0, "mean_signal_strength": r.strength})
    return pd.DataFrame(out)


def entity_findings(S, R, F, dq, L, expl):
    ev = []   # (cse, period, cap, dim, polarity, strength, source, note, signal_uids, basis)
    ent = S[S.target_type == "entity"]
    for r in ent.to_dict("records"):
        kpi = r.get("kpi") if isinstance(r.get("kpi"), str) else None
        for c in caps_of(r):
            ev.append((r["cse_id"], r["period"], c, r["dimension"], +1, r["strength"], r["signal_id"], r["rationale"], [r["signal_uid"]], basis_of(r["signal_id"], kpi)))
    sig_uids = S[S.target_type != "entity"].groupby(["cse_id", "period", "signal_id"]).signal_uid.apply(list)
    for r in R[R.entity_significant].itertuples():
        m = META[r.signal_id]
        note = (f"{r.n} {m['name'].lower()} signals ({r.rate:.1%} of {m['class'].replace('_', ' ')} base) vs peer median "
                f"{r.peer_median:.1%} (z={r.z:+.1f})")
        uids = sig_uids.get((r.cse_id, r.period, r.signal_id), [])
        # systemic: a large share of the eligible base, or >=3x peers (a single occurrence suffices where peers have none)
        systemic = (r.n >= 3 and r.rate >= .5) or (r.rate >= 3 * r.peer_median and (r.n >= 3 or r.peer_median == 0))
        for c in [c for c, w in m["capabilities"].items() if w >= MIN_CAP_W]:
            ev.append((r.cse_id, r.period, c, "peer", +1, r.strength, r.signal_id + ":rate", note, [], ROLL_BASIS.get(r.signal_id, r.signal_id)))
            if systemic:   # the volume of target-level records is itself substantial evidence in the signal's own dimension
                # same measurement as the peer roll-up above (rate and volume come from the same records), so it shares the
                # roll-up's evidence basis and cannot count as a second independent dimension
                ev.append((r.cse_id, r.period, c, m["dimension"], +1, r.mean_signal_strength, r.signal_id,
                           f"systemic: {r.n} of {r.denominator} eligible ({r.rate:.0%})", uids[:200], ROLL_BASIS.get(r.signal_id, r.signal_id)))
    E = pd.DataFrame(ev, columns=["cse_id", "period", "capability", "dimension", "polarity", "strength", "source", "note", "signal_uids", "basis"])
    # contradiction check: where many fast closures are explained by documented automation, an entity-level
    # 'closes too fast' reading (EG07 / PD01 fast_close_rate / AN03) is contradicted by process evidence
    fast = S[S.signal_id == "EG02"][["cse_id", "period", "target_id"]]
    fast = fast.assign(explained=fast.target_id.isin(expl))
    share = fast.groupby(["cse_id", "period"]).explained.agg(["mean", "sum"])
    con = []
    for (cse, per), r in share.iterrows():
        if r["mean"] >= .3:
            for c in ["INV", "OD"]:
                con.append((cse, per, c, "process", -1, float(r["mean"]), "CHK:automation",
                            f"{int(r['sum'])} fast closures ({r['mean']:.0%}) were performed by documented automation with investigation and response steps", [], "automation"))
    E = pd.concat([E, pd.DataFrame(con, columns=E.columns)], ignore_index=True)
    # temporal persistence: consecutive periods with non-temporal support for the same (cse, capability)
    periods = sorted(F.period.unique()); pidx = {p: i for i, p in enumerate(periods)}
    sup = E[(E.polarity > 0) & (E.dimension != "temporal")].groupby(["cse_id", "capability"]).period.apply(lambda s: sorted(set(s)))
    tmp = []
    for (cse, cap), ps in sup.items():
        run = 0; prev = None
        for p in ps:
            run = run + 1 if prev is not None and pidx[p] == pidx[prev] + 1 else 1
            if run >= 2:
                tmp.append((cse, p, cap, "temporal", +1, min(1, .4 + .15 * (run - 1)), "CHK:persistence",
                            f"{CAP_NAMES[cap]} concerns at {cse} persist for {run} consecutive periods", [], "persistence"))
            prev = p
    E = pd.concat([E, pd.DataFrame(tmp, columns=E.columns)], ignore_index=True)
    E["dq"] = E.set_index(["cse_id", "period"]).index.map(dq).fillna(1.0)
    # one dimension per basis: prefer the more specific (non-peer) dimension, then the stronger item
    E["_spec"] = (E.dimension != "peer").astype(int)
    E = E.sort_values(["_spec", "strength"], ascending=False)
    keep = E.polarity < 0
    first = ~E.duplicated(["cse_id", "period", "capability", "basis", "polarity"])
    dimset = E[first].groupby(["cse_id", "period", "capability", "basis"]).dimension.first()
    E["counted"] = keep | [dimset.get((c, p, k, b)) == d for c, p, k, b, d in zip(E.cse_id, E.period, E.capability, E.basis, E.dimension)]
    E = E.drop(columns="_spec")
    rows = []
    for (cse, per, cap), g in E.groupby(["cse_id", "period", "capability"]):
        supd = g[(g.polarity > 0) & g.counted].groupby("dimension").strength.max()
        cond = g[g.polarity < 0].groupby("dimension").strength.max()
        d = float(g.dq.iloc[0]); st = status_of(len(supd), len(cond), d)
        top = g[(g.polarity > 0) & g.counted].sort_values("strength", ascending=False).drop_duplicates("dimension")
        rows.append({"level": "entity", "target_type": "entity", "target_id": cse, "cse_id": cse, "period": per, "capability": cap,
                     "capability_name": CAP_NAMES[cap], "status": st, "n_supporting_dims": len(supd), "n_contradicting_dims": len(cond),
                     "supporting_dims": "|".join(sorted(supd.index)), "contradicting_dims": "|".join(sorted(cond.index)),
                     "strength": float(supd.mean()) if len(supd) else 0.0, "dq_score": d,
                     "signal_ids": "|".join(sorted({s.split(":")[0] for s in g.source if not s.startswith("CHK")})),
                     "signal_uids": json.dumps(sorted({u for us in g.signal_uids for u in us})[:500]),
                     "evidence": json.dumps([{"dimension": r.dimension, "polarity": int(r.polarity), "strength": round(r.strength, 3),
                                              "source": r.source, "basis": r.basis, "counted": bool(r.counted), "note": r.note}
                                             for r in g.sort_values("strength", ascending=False).itertuples()][:25]),
                     "rationale": f"{CAP_NAMES[cap]} at {cse} ({per}): " + "; ".join(f"[{r.dimension}] {r.note}" for r in top.head(4).itertuples())
                                  + ("" if not len(cond) else " — BUT " + "; ".join(g[g.polarity < 0].note.unique()))})
    return add_trajectory(pd.DataFrame(rows), periods), E


def add_trajectory(ENT: pd.DataFrame, periods: list) -> pd.DataFrame:
    """Group consecutive actionable periods of one (entity, capability) into an EPISODE and label how it unfolds.

    A deviation that is present, unchanged, from the first period on and for most of the record is a STANDING
    deviation: it may be a long-standing control gap or simply a structural trait of that organisation (estate,
    sector, size) that the peer group does not capture. Data alone cannot tell the two apart, so such findings are
    labelled and sent to the examiner as one episode instead of as one new risk per month. An episode that begins
    after the first period is NEW: a change against the entity's own past, the strongest kind of supervisory signal."""
    ENT = ENT.copy()
    pidx = {p: i for i, p in enumerate(periods)}
    act = ENT[ENT.status.isin(["corroborated", "partially_corroborated"])]
    ep_of, info = {}, {}
    for (cse, cap), g in act.groupby(["cse_id", "capability"]):
        ps = sorted(g.period, key=pidx.get); k = 0; start = ps[0]; prev = None; members = []
        def close(members, start):
            nonlocal k
            k += 1; eid = f"EP-{cse}-{cap}-{k}"
            n = len(members); first = pidx[members[0]] == 0
            traj = "standing" if (first and n >= 4) else ("new" if not first else "emerging")
            for m in members: ep_of[(cse, m, cap)] = eid
            info[eid] = (members[0], members[-1], n, traj)
        for p in ps:
            if prev is not None and pidx[p] != pidx[prev] + 1:
                close(members, start); members = []; start = p
            members.append(p); prev = p
        close(members, start)
    ENT["episode_id"] = [ep_of.get((c, p, k)) for c, p, k in zip(ENT.cse_id, ENT.period, ENT.capability)]
    for col, i in (("episode_start", 0), ("episode_end", 1), ("episode_periods", 2), ("trajectory", 3)):
        ENT[col] = ENT.episode_id.map(lambda e: info[e][i] if e in info else None)
    return ENT


# entity-level evidence that speaks to the same concern as a target-level signal (context for that target)
LINK = {"EG02": [("EG07", None), ("PD01", "fast_close_rate"), ("AN03", "fast_close_rate")],
        "EG01": [("PD01", "inv_missing_rate"), ("PD01", "deep_inv_rate")],
        "EG03": [("NS04", None), ("PD01", "esc_coverage")], "EG10": [("NS04", None)],
        "EG11": [("PD01", "resp_missing_rate")], "NS01": [("NS06", "env")], "EG06": [], "EG05": [], "EG04": [], "EG09": [], "AN02": []}


def target_findings(S, R, ENT, dq, L, expl):
    at = S[S.target_type != "entity"].copy()
    key = ["target_type", "target_id", "period"]
    # primary capability = most frequent capability among the target's signals
    capx = at[key + ["capabilities"]].assign(cap=at.capabilities.map(lambda c: [k for k, w in json.loads(c).items() if w >= MIN_CAP_W])).explode("cap")
    pcap = capx.groupby(key + ["cap"]).size().rename("n").reset_index().sort_values("n", ascending=False).drop_duplicates(key).set_index(key).cap
    # own evidence: signal dimensions
    own = at.groupby(key + ["dimension"]).strength.max().unstack()
    chk = pd.DataFrame(index=own.index); notes = pd.Series("", index=own.index); con = pd.Series(np.nan, index=own.index)
    sids = at.groupby(key).signal_id.agg(lambda s: "|".join(sorted(set(s))))
    # check 1: fast closure — contradicted by documented automation, corroborated by absence of substantive investigation
    f = at[at.signal_id == "EG02"][key].drop_duplicates().merge(L.drop(columns=["cse_id", "period"]), left_on="target_id", right_on="case_id")
    f = f.set_index(key)
    ex = f.index[f.case_id.isin(expl)]; noinv = f.index[~f.case_id.isin(expl) & (f.n_deep_investigative == 0)]
    con.loc[ex] = .8; notes.loc[ex] += "closed by documented automation that recorded investigation and response steps; "
    chk.loc[noinv, "process"] = .6; notes.loc[noinv] += "no substantive investigative action recorded; "
    # check 2: silent asset for >=3 periods
    ns = at[at.signal_id == "NS01"].assign(sp=lambda d: d.evidence.map(lambda e: json.loads(e).get("silent_periods", 0)),
                                           env=lambda d: d.evidence.map(lambda e: json.loads(e).get("environment")))
    long_ = ns[ns.sp >= 3].set_index(key)
    chk.loc[long_.index, "temporal"] = (.3 + .1 * long_.sp).clip(upper=1).values; notes.loc[long_.index] += "silent for 3+ consecutive periods; "
    # check 2b: repeated alerts — the unresolved repeats themselves are process evidence (no root cause / remediation recorded)
    rp = at[at.signal_id == "EG05"].assign(nu=lambda d: d.evidence.map(lambda e: json.loads(e).get("n_unresolved", 0))).set_index(key)
    rp = rp[rp.nu >= 3]
    chk.loc[rp.index, "process"] = .6; notes.loc[rp.index] += "repeat cases recorded neither root cause nor remediation; "
    # check 3: bulk closure batch lacks investigation
    for r in at[at.signal_id == "EG09"].itertuples():
        ids = json.loads(r.evidence).get("case_ids", [])
        share = float((~L.set_index("case_id").reindex(ids).has_investigation.fillna(True).astype(bool)).mean()) if ids else 0
        if share >= .5:
            k = (r.target_type, r.target_id, r.period); chk.loc[k, "lifecycle"] = .7; notes.loc[k] += f"{share:.0%} of the batch-closed cases have no investigation stage; "
    # check 4: target persistence (same asset/analyst/control flagged in the previous period)
    periods = sorted(S.period.unique()); prev = {p: periods[i - 1] for i, p in enumerate(periods) if i}
    idx = own.index.to_frame(index=False)
    flagged = set(map(tuple, idx.values))
    pers = [(t, i, p) for t, i, p in idx.values if t != "case" and p in prev and (t, i, prev[p]) in flagged]
    chk.loc[pers, "temporal"] = np.fmax(chk.reindex(pers).get("temporal", pd.Series(np.nan, index=pers)).values, .6) if pers else None
    notes.loc[pers] += "same target flagged in the previous period; "
    # context: peer evidence of the same concern at the entity (significant roll-up, or linked entity-level signal)
    sigroll = set(zip(R[R.significant].cse_id, R[R.significant].period, R[R.significant].signal_id))
    ent = S[S.target_type == "entity"]
    entsig = set(zip(ent.cse_id, ent.period, ent.signal_id, ent.get("kpi", pd.Series(None, index=ent.index)).fillna("")))
    ns06 = set((r.cse_id, r.period, json.loads(r.evidence).get("environment")) for r in ent[ent.signal_id == "NS06"].itertuples())
    corr_temporal = set(zip(ENT[(ENT.status == "corroborated") & ENT.supporting_dims.str.contains("temporal")].cse_id,
                            ENT[(ENT.status == "corroborated") & ENT.supporting_dims.str.contains("temporal")].period,
                            ENT[(ENT.status == "corroborated") & ENT.supporting_dims.str.contains("temporal")].capability))
    cse_of = at.groupby(key).cse_id.first()
    env_of = ns.groupby(key).env.first()
    ctx_peer, ctx_temp = [], []
    for k, ss in sids.items():
        cse, per = cse_of[k], k[2]; hit = False
        for sid in ss.split("|"):
            if (cse, per, sid) in sigroll: hit = True; break
            for lsid, lkpi in LINK.get(sid, []):
                if lkpi == "env":
                    if (cse, per, env_of.get(k)) in ns06: hit = True
                elif (cse, per, lsid, lkpi or "") in entsig: hit = True
        ctx_peer.append(hit)
        ctx_temp.append((cse, per, pcap.get(k)) in corr_temporal)
    ctx = pd.DataFrame({"peer": ctx_peer, "temporal": ctx_temp}, index=sids.index)
    notes.loc[ctx.index[ctx.peer]] += "the same concern stands out at entity level versus peers; "
    # combine
    own_all = own.combine_first(chk) if len(chk.columns) else own
    own_all = own_all.reindex(columns=sorted(set(own.columns) | set(chk.columns)))
    for c in chk.columns: own_all[c] = np.fmax(own.get(c, pd.Series(np.nan, index=own.index)), chk[c])
    n_own = own_all.notna().sum(axis=1)
    ctx_only = pd.DataFrame({"peer": ctx.peer & own_all.get("peer", pd.Series(np.nan, index=own_all.index)).isna(),
                             "temporal": ctx.temporal & own_all.get("temporal", pd.Series(np.nan, index=own_all.index)).isna()})
    n_ctx = ctx_only.sum(axis=1)
    n_con = con.notna().astype(int)
    d = pd.Series([dq.get((cse_of[k], k[2]), 1.0) for k in own_all.index], index=own_all.index)
    n_tot = n_own + n_ctx
    status = np.select([(n_con > 0), (d < DQ_MIN) | (n_tot <= 1), (n_own >= 2) & (n_tot >= 3)],
                       ["contradictory", "ambiguous", "corroborated"], "partially_corroborated")
    dims_txt = [ "|".join(sorted(list(own_all.columns[own_all.loc[k].notna()]) + [f"{c}(context)" for c in ctx_only.columns if ctx_only.loc[k, c]]))
                 for k in own_all.index]
    strength = own_all.mean(axis=1)
    top = at.sort_values("strength", ascending=False).groupby(key).rationale.agg(lambda s: " ".join(s.head(2)))
    uids = at.groupby(key).signal_uid.agg(lambda s: json.dumps(list(s)))
    out = own_all.index.to_frame(index=False)
    out["level"] = out.target_type; out["cse_id"] = cse_of.reindex(own_all.index).values
    out["capability"] = pcap.reindex(own_all.index).values; out["capability_name"] = out.capability.map(CAP_NAMES)
    out["status"] = status; out["n_supporting_dims"] = n_tot.values; out["n_own_dims"] = n_own.values; out["n_contradicting_dims"] = n_con.values
    out["supporting_dims"] = dims_txt; out["contradicting_dims"] = np.where(n_con.values > 0, "process", "")
    out["strength"] = strength.values; out["dq_score"] = d.values; out["signal_ids"] = sids.reindex(own_all.index).values
    out["signal_uids"] = uids.reindex(own_all.index).values
    n = notes.reindex(own_all.index).str.rstrip("; ")
    out["evidence"] = n.map(lambda x: json.dumps([y for y in x.split("; ") if y])).values
    out["rationale"] = (top.reindex(own_all.index) + np.where(n.values != "", " Corroboration: " + n.values + ".", "")).values
    return out


def run():
    S = pd.read_parquet(WAREHOUSE / "signals.parquet"); F = pd.read_parquet(WAREHOUSE / "features.parquet")
    La = pd.read_parquet(WAREHOUSE / "lifecycle", columns=["cse_id", "period", "assignee_id"])
    F = F.merge(La.groupby(["cse_id", "period"]).assignee_id.nunique().rename("n_analysts").reset_index(), on=["cse_id", "period"])
    F = F.merge(pd.read_parquet(WAREHOUSE / "controls", columns=["cse_id", "period"]).groupby(["cse_id", "period"]).size().rename("n_controls").reset_index(), on=["cse_id", "period"])
    dqs = pd.read_parquet(WAREHOUSE / "dq_score"); dq = dict(zip(zip(dqs.cse_id, dqs.period), dqs.dq_score))
    assets = pd.read_parquet(WAREHOUSE / "assets", columns=["cse_id", "period", "criticality", "declared_monitored"])
    F = F.merge(assets[assets.declared_monitored.astype(bool) & (assets.criticality >= 3)].groupby(["cse_id", "period"]).size()
                .rename("n_crit_monitored").reset_index(), on=["cse_id", "period"], how="left")
    LC = pd.read_parquet(WAREHOUSE / "lifecycle", columns=["case_id", "cse_id", "period", "has_closure", "severity", "priority",
                         "escalation_expected", "response_expected", "has_escalation", "disposition", "automated",
                         "n_deep_investigative", "has_response", "has_investigation"])
    expl = explained_fast(S, LC)
    R = rollups(S, F, LC, expl)
    ENT, E = entity_findings(S, R, F, dq, LC, expl)
    TGT = target_findings(S, R, ENT, dq, LC, expl)
    FND = pd.concat([ENT, TGT], ignore_index=True)
    FND.insert(0, "finding_id", [f"FND-{i:06d}" for i in range(len(FND))])
    return FND, R, E


def main(argv=None):
    argparse.ArgumentParser().parse_args(argv)
    FND, R, E = run()
    FND.to_parquet(WAREHOUSE / "findings.parquet", index=False); R.to_parquet(WAREHOUSE / "rollups.parquet", index=False)
    E.assign(signal_uids=E.signal_uids.map(json.dumps)).to_parquet(WAREHOUSE / "entity_evidence.parquet", index=False)
    print(FND.groupby(["level", "status"]).size().unstack(fill_value=0).to_string())
    log_event("triangulate", n_findings=len(FND), by_status=FND.status.value_counts().to_dict())


if __name__ == "__main__":
    main(sys.argv[1:])
