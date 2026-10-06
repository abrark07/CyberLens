"""Read model for the API: small analytic outputs cached in memory, large operational tables queried on
demand with DuckDB straight from the Parquet warehouse (keeps memory low on modest offline hardware)."""
from __future__ import annotations
import json, re, threading
import duckdb, numpy as np, pandas as pd
from ..pipeline.common import WAREHOUSE, ROOT, load_yaml
from ..pipeline import sampling as SP
from .explain import resolution

CAT = load_yaml("signals.yaml")
CAPS = CAT["capabilities"]
TOL = next(s for s in CAT["signals"] if s["id"] == "EG08")["params"]["tolerance"]
DIMENSIONS = ["process", "lifecycle", "peer", "temporal", "coverage", "declared", "data_quality"]


def _clean(v):
    if isinstance(v, (np.integer,)): return int(v)
    if isinstance(v, (np.floating,)): return None if np.isnan(v) else float(v)
    if isinstance(v, (np.bool_,)): return bool(v)
    if isinstance(v, (pd.Timestamp,)): return None if pd.isna(v) else v.isoformat()
    if isinstance(v, float) and np.isnan(v): return None
    if v is pd.NaT: return None
    return v


def records(df: pd.DataFrame) -> list[dict]:
    return [{k: _clean(v) for k, v in r.items()} for r in df.to_dict("records")]


class Store:
    def __init__(self):
        self._lock = threading.Lock(); self._stamp = None; self.ready = False
        self.reload()

    # ------------------------------------------------------------------ cache management
    def _current_stamp(self):
        p = WAREHOUSE / "review_queues.parquet"
        return p.stat().st_mtime if p.exists() else None

    def reload(self, force=False):
        with self._lock:
            stamp = self._current_stamp()
            if stamp is None:
                self.ready = False; self._stamp = None; return
            if stamp == self._stamp and not force: return
            r = lambda n: pd.read_parquet(WAREHOUSE / n)
            self.findings = r("scored_findings.parquet")
            self.sri_cap = r("sri_capability.parquet"); self.sri = r("sri_overall.parquet")
            self.queues = r("review_queues.parquet"); self.features = r("features.parquet")
            self.signals = r("signals.parquet")
            self.dq = r("dq_score"); self.dq_issues = r("dq_issues")
            self.profiles = r("cse_profile")
            ex = lambda n: pd.read_parquet(WAREHOUSE / n) if (WAREHOUSE / n).exists() else None
            self.sampling_plan = ex("sampling_plan.parquet"); self.sampling_draw = ex("sampling_draw.parquet")
            self.provenance = ex("provenance")
            vp = WAREHOUSE / "validation" / "validation_report.json"
            self.validation = json.loads(vp.read_text()) if vp.exists() else None
            self.periods = sorted(self.sri.period.unique().tolist())
            self.cses = sorted(self.sri.cse_id.unique().tolist())
            self._f_by_id = self.findings.set_index("finding_id")
            self._sig_by_uid = self.signals.set_index("signal_uid")
            self._stamp = stamp; self.ready = True

    def check(self):
        if self._current_stamp() != self._stamp: self.reload()
        return self.ready

    # ------------------------------------------------------------------ duckdb helpers (large tables)
    def q(self, sql: str, params=None) -> pd.DataFrame:
        con = duckdb.connect(); con.execute("SET threads=2")
        try:
            return con.execute(sql, params or []).df()
        except duckdb.IOException:          # no partition matches the identifier -> treat as not found
            return pd.DataFrame()
        finally:
            con.close()

    def table(self, name, key: str | None = None):
        """Parquet scan for a warehouse table, pruned to the partitions an identifier belongs to.
        IDs carry their CSE (and, for case-level records, the period): CSE09-CAS-202609-000123, CSE01-AS-123, CSE05-AN02."""
        pattern = "*"
        if key:
            m = re.match(r"^([A-Za-z0-9_]+)-(?:CAS|ALT|EVT|ESC)-(\d{4})(\d{2})-", key)
            if m: pattern = f"{m.group(1)}_{m.group(2)}-{m.group(3)}"
            else: pattern = key.split("-")[0] + "_*"
        return f"read_parquet('{(WAREHOUSE / name).as_posix()}/{pattern}.parquet', union_by_name=true)"

    # ------------------------------------------------------------------ views
    def meta(self):
        prof = self.profiles.sort_values("period").drop_duplicates("cse_id", keep="last")
        return {"periods": self.periods, "latest_period": self.periods[-1] if self.periods else None,
                "capabilities": [{"id": k, "name": v} for k, v in CAPS.items()], "dimensions": DIMENSIONS,
                "entities": records(prof[["cse_id", "sector", "size_band", "soc_model", "analyst_headcount", "ot_environment"]])}

    def overview(self, period):
        F = self.findings[self.findings.period == period]; feat = self.features[self.features.period == period]
        S = self.sri[self.sri.period == period].sort_values("rank_in_period")
        trend = self.sri.pivot(index="cse_id", columns="period", values="sri_overall")
        prof = self.profiles[self.profiles.period == period].set_index("cse_id")
        ranking = []
        for r in S.itertuples():
            prev_p = self.periods[self.periods.index(period) - 1] if self.periods.index(period) else None
            ranking.append({"cse_id": r.cse_id, "rank": int(r.rank_in_period), "sri": round(r.sri_overall, 1), "sri_max": round(r.sri_max, 1),
                            "top_capability": r.top_capability, "confidence": round(r.confidence, 2),
                            "sector": prof.sector.get(r.cse_id), "size_band": prof.size_band.get(r.cse_id),
                            "trend": [None if pd.isna(v) else round(v, 1) for v in trend.loc[r.cse_id, self.periods]],
                            "delta": None if prev_p is None else round(r.sri_overall - trend.loc[r.cse_id, prev_p], 1)})
        hm = self.sri_cap[self.sri_cap.period == period]
        ent = F[F.level == "entity"].set_index(["cse_id", "capability"])
        heat = []
        for r in hm.itertuples():
            st = ent.status.get((r.cse_id, r.capability)) if (r.cse_id, r.capability) in ent.index else None
            fid = ent.finding_id.get((r.cse_id, r.capability)) if (r.cse_id, r.capability) in ent.index else None
            heat.append({"cse_id": r.cse_id, "capability": r.capability, "sri": round(r.sri, 1), "status": st, "finding_id": fid})
        qc = self.queues[self.queues.period == period].groupby("queue").size().to_dict()
        return {"period": period,
                "tiles": {"entities": len(S), "alerts": int(feat.n_alerts.sum()), "cases": int(feat.n_cases.sum()),
                          "signals": int((self.signals.period == period).sum()),
                          "corroborated": int((F.status == "corroborated").sum()),
                          "partially_corroborated": int((F.status == "partially_corroborated").sum()),
                          "examiner_judgement": int(qc.get("examiner_judgement", 0)),
                          "review_items": int(sum(v for k, v in qc.items() if k in ("control", "process", "alert_sample")))},
                "status_counts": F.groupby(["level", "status"]).size().unstack(fill_value=0).reset_index().pipe(records),
                "ranking": ranking, "heatmap": heat}

    def entity(self, cse, period):
        prof = self.profiles[(self.profiles.cse_id == cse) & (self.profiles.period == period)]
        if prof.empty: return None
        feat = self.features[(self.features.cse_id == cse) & (self.features.period == period)].iloc[0]
        caps = self.sri_cap[(self.sri_cap.cse_id == cse) & (self.sri_cap.period == period)]
        trend = self.sri_cap[self.sri_cap.cse_id == cse].pivot(index="period", columns="capability", values="sri").reindex(self.periods)
        overall = self.sri[self.sri.cse_id == cse].set_index("period").reindex(self.periods)
        F = self.findings[(self.findings.cse_id == cse) & (self.findings.period == period)]
        ent = F[F.level == "entity"].sort_values("score", ascending=False)
        kpis = [("Mean time to acknowledge (min)", "reported_mttd_min", "mttd_obs"), ("Median time to close (min)", "reported_mttr_min", "mttr_obs"),
                ("Escalations per high-priority case", "reported_escalation_rate", "esc_rate_obs"), ("SLA compliance", "reported_sla_compliance", "sla_obs"),
                ("Critical assets producing alerts", "reported_coverage_pct", "cov_obs")]
        kpi_rows = []
        for label, rep, obs in kpis:
            rv, ov = _clean(feat[rep]), _clean(feat[obs])
            gap = None if rv is None or not ov else (rv - ov) / ov
            kpi_rows.append({"kpi": label, "reported": rv, "observed": ov, "gap": gap, "flag": gap is not None and abs(gap) > TOL})
        obs_cols = ["n_alerts", "n_cases", "tp_rate", "fp_rate", "fast_close_rate", "sla_compliance", "esc_coverage", "inv_missing_rate",
                    "resp_missing_rate", "crit_coverage", "crit_coverage_ot", "crit_coverage_it", "alerts_per_asset", "cases_per_analyst_day"]
        peer = self.features[self.features.period == period][obs_cols].median()
        counts = F.groupby(["level", "status"]).size().unstack(fill_value=0)
        samples = self.queues[(self.queues.queue == "alert_sample_by_entity") & (self.queues.cse_id == cse) & (self.queues.period == period)]
        dq = self.dq[(self.dq.cse_id == cse) & (self.dq.period == period)]
        return {"cse_id": cse, "period": period, "profile": records(prof)[0],
                "sri": _clean(overall.loc[period, "sri_overall"]), "rank": _clean(overall.loc[period, "rank_in_period"]),
                "capabilities": [{"capability": r.capability, "name": CAPS[r.capability], "sri": round(r.sri, 1), "status": r.entity_status} for r in caps.itertuples()],
                "trend": {"periods": self.periods, "overall": [_clean(v) for v in overall.sri_overall],
                          "by_capability": {c: [_clean(v) for v in trend[c]] for c in trend.columns}},
                "kpis": kpi_rows,
                "observed": [{"metric": c, "value": _clean(feat[c]), "peer_median": _clean(peer[c])} for c in obs_cols],
                "entity_findings": records(ent[["finding_id", "capability", "capability_name", "status", "supporting_dims", "contradicting_dims", "score", "rationale"]]),
                "finding_counts": records(counts.reset_index()) if len(counts) else [],
                "samples": records(samples.merge(self.findings[["finding_id", "supporting_dims", "contradicting_dims"]], on="finding_id", how="left")),
                "data_quality": records(dq)[0] if len(dq) else None}

    def queue(self, period, queue, limit=100):
        Q = self.queues[(self.queues.period == period) & (self.queues.queue == queue)].sort_values("rank").head(limit)
        Q = Q.merge(self.findings[["finding_id", "level", "supporting_dims", "contradicting_dims", "capability_name", "signal_ids"]], on="finding_id", how="left")
        return records(Q)

    def findings_page(self, period=None, cse=None, level=None, status=None, capability=None, text=None, limit=50, offset=0):
        F = self.findings
        if period: F = F[F.period == period]
        if cse: F = F[F.cse_id == cse]
        if level: F = F[F.level == level]
        if status: F = F[F.status == status]
        if capability: F = F[F.capability == capability]
        if text: F = F[F.rationale.str.contains(text, case=False, regex=False) | F.target_id.str.contains(text, case=False, regex=False)]
        F = F.sort_values("score", ascending=False)
        cols = ["finding_id", "level", "target_id", "cse_id", "period", "capability", "capability_name", "status", "supporting_dims",
                "contradicting_dims", "score", "signal_ids", "rationale"]
        return {"total": int(len(F)), "items": records(F.iloc[offset: offset + limit][cols])}

    def finding(self, fid):
        if fid not in self._f_by_id.index: return None
        f = self._f_by_id.loc[fid]
        d = {k: _clean(v) for k, v in f.items()}; d["finding_id"] = fid
        d["evidence"] = json.loads(f.evidence) if isinstance(f.evidence, str) else []
        uids = json.loads(f.signal_uids) if isinstance(f.signal_uids, str) else []
        sig = self._sig_by_uid.reindex([u for u in uids if u in self._sig_by_uid.index])
        sig = sig.reset_index().sort_values("strength", ascending=False).head(200)
        sig["evidence"] = sig.evidence.map(json.loads); sig["capabilities"] = sig.capabilities.map(json.loads)
        d["signals"] = records(sig[["signal_uid", "signal_id", "signal_name", "class", "kind", "dimension", "ps_ref", "target_type", "target_id", "strength", "rationale", "evidence", "capabilities"]])
        d["signal_count"] = len(uids)
        d["score_factors"] = {k: _clean(f[k]) for k in ["f_impact", "f_strength", "f_corroboration", "f_persistence", "f_dq", "run_periods", "score"]}
        # how this finding reads over time (same target & capability)
        hist = self.findings[(self.findings.target_id == f.target_id) & (self.findings.capability == f.capability) & (self.findings.level == f.level)]
        d["history"] = records(hist[["period", "status", "score", "finding_id"]].sort_values("period"))
        d["resolution"] = resolution(d)
        return d

    # ------------------------------------------------------------------ assurance sampling (sizes recomputed for any tolerance / confidence)
    def sampling(self, period, p=SP.DEFAULT_P, conf=SP.DEFAULT_CONF):
        if self.sampling_plan is None: return None
        P = self.sampling_plan[self.sampling_plan.period == period]
        rows = []
        for r in P.sort_values("cse_id").itertuples():
            n = SP.required_sample(int(r.unflagged), p, conf)
            rows.append({"cse_id": r.cse_id, "cases": int(r.cases), "flagged": int(r.flagged), "judgement": int(r.judgement), "unflagged": int(r.unflagged),
                         "sample_size": n, "bound_if_clean": SP.clean_sample_bound(int(r.unflagged), n, conf), "seed": int(r.seed)})
        return {"period": period, "tolerable_rate": p, "confidence": conf, "entities": rows,
                "method": "Discovery sampling on the cases CyberLens did not flag: exact hypergeometric sample size; seeded random draw (sha1 of entity and period), reproducible."}

    def sampling_cases(self, cse, period, p=SP.DEFAULT_P, conf=SP.DEFAULT_CONF):
        if self.sampling_plan is None: return None
        r = self.sampling_plan[(self.sampling_plan.cse_id == cse) & (self.sampling_plan.period == period)]
        if r.empty: return None
        r = r.iloc[0]; n = SP.required_sample(int(r.unflagged), p, conf)
        d = self.sampling_draw[(self.sampling_draw.cse_id == cse) & (self.sampling_draw.period == period)].sort_values("order").head(n)
        sev = d.severity.value_counts().to_dict()
        return {"cse_id": cse, "period": period, "tolerable_rate": p, "confidence": conf, "population": int(r.unflagged), "sample_size": n,
                "bound_if_clean": SP.clean_sample_bound(int(r.unflagged), n, conf), "seed": int(r.seed), "severity_mix": {k: int(v) for k, v in sev.items()},
                "cases": records(d[["order", "case_id", "severity", "priority"]])}

    def provenance_rows(self):
        return [] if self.provenance is None else records(self.provenance.sort_values(["cse_id", "period"]))

    def case(self, case_id):
        lc = self.q(f"SELECT * FROM {self.table('lifecycle', case_id)} WHERE case_id = ?", [case_id])
        if lc.empty: return None
        L = records(lc)[0]
        al = self.q(f"SELECT * FROM {self.table('alerts', case_id)} WHERE case_id = ? ORDER BY created_at", [case_id])
        ev = self.q(f"SELECT * FROM {self.table('investigation_events', case_id)} WHERE case_id = ? ORDER BY seq", [case_id])
        es = self.q(f"SELECT * FROM {self.table('escalations', case_id)} WHERE case_id = ?", [case_id])
        di = self.q(f"SELECT * FROM {self.table('dispositions', case_id)} WHERE case_id = ?", [case_id])
        sg = self.signals[self.signals.target_id == case_id]
        fn = self.findings[(self.findings.target_id == case_id)]
        stages = [("Alert raised", L.get("first_alert_at"), True), ("Acknowledged", L.get("ack_at"), L.get("has_ack")),
                  ("Investigated", L.get("first_investigate_at"), L.get("has_investigation")),
                  ("Escalated", L.get("first_escalated_at"), L.get("has_escalation")),
                  ("Response", L.get("first_response_at"), L.get("has_response")), ("Closed", L.get("closed_at"), L.get("has_closure"))]
        expected = {"Investigated": L.get("investigation_expected"), "Escalated": L.get("escalation_expected"), "Response": L.get("response_expected")}
        return {"lifecycle": L, "stages": [{"stage": s, "at": t, "present": bool(p), "expected": bool(expected.get(s, s in ("Alert raised", "Acknowledged", "Closed")))}
                                            for s, t, p in stages],
                "alerts": records(al), "events": records(ev), "escalations": records(es), "disposition": records(di)[0] if len(di) else None,
                "signals": records(sg[["signal_uid", "signal_id", "signal_name", "dimension", "strength", "rationale"]]),
                "findings": records(fn[["finding_id", "status", "capability_name", "score"]])}

    def asset(self, asset_id):
        a = self.q(f"SELECT * FROM {self.table('assets', asset_id)} WHERE asset_id = ? ORDER BY period", [asset_id])
        if a.empty: return None
        counts = self.q(f"SELECT period, count(*) n, count(DISTINCT detector_id) detectors FROM {self.table('alerts', asset_id)} WHERE asset_id = ? GROUP BY period ORDER BY period", [asset_id])
        recent = self.q(f"SELECT alert_id, case_id, created_at, detector_id, category, severity FROM {self.table('alerts', asset_id)} WHERE asset_id = ? ORDER BY created_at DESC LIMIT 25", [asset_id])
        sg = self.signals[self.signals.target_id == asset_id].sort_values("period")
        return {"asset": records(a.tail(1))[0], "alerts_by_period": records(counts), "recent_alerts": records(recent),
                "signals": records(sg[["signal_uid", "signal_id", "signal_name", "period", "dimension", "strength", "rationale"]]),
                "findings": records(self.findings[self.findings.target_id == asset_id][["finding_id", "period", "status", "capability_name", "score"]])}

    def analyst(self, analyst_id):
        st = self.q(f"""SELECT period, count(*) cases, median(time_to_close_min) median_ttc, avg(n_investigative) inv_per_case,
                        avg(CASE WHEN disposition='false_positive' THEN 1 ELSE 0 END) fp_rate
                        FROM {self.table('lifecycle', analyst_id)} WHERE assignee_id = ? AND has_closure GROUP BY period ORDER BY period""", [analyst_id])
        if st.empty: return None
        notes = self.q(f"""SELECT e.note_text, count(*) n FROM {self.table('investigation_events', analyst_id)} e JOIN {self.table('cases', analyst_id)} c USING (case_id)
                           WHERE c.assignee_id = ? AND e.note_text IS NOT NULL GROUP BY 1 ORDER BY n DESC LIMIT 12""", [analyst_id])
        sg = self.signals[self.signals.target_id == analyst_id].sort_values("period")
        return {"analyst_id": analyst_id, "by_period": records(st), "top_notes": records(notes),
                "signals": records(sg[["signal_uid", "signal_id", "signal_name", "period", "dimension", "strength", "rationale"]]),
                "findings": records(self.findings[self.findings.target_id == analyst_id][["finding_id", "period", "status", "capability_name", "score"]])}

    def control(self, control_id):
        c = self.q(f"SELECT * FROM {self.table('controls', control_id)} WHERE control_id = ? ORDER BY period", [control_id])
        if c.empty: return None
        st = self.q(f"""SELECT period, count(*) alerts, avg(CASE WHEN acknowledged_at IS NULL THEN 1 ELSE 0 END) unacked,
                        avg(CASE WHEN case_id IS NULL THEN 1 ELSE 0 END) uncased FROM {self.table('alerts', control_id)} WHERE source_control_id = ? GROUP BY period ORDER BY period""", [control_id])
        sg = self.signals[self.signals.target_id == control_id].sort_values("period")
        return {"control": records(c.tail(1))[0], "by_period": records(st),
                "signals": records(sg[["signal_uid", "signal_id", "signal_name", "period", "dimension", "strength", "rationale"]]),
                "findings": records(self.findings[self.findings.target_id == control_id][["finding_id", "period", "status", "capability_name", "score"]])}

    def catalog(self):
        fired = self.signals.groupby("signal_id").agg(n=("signal_uid", "size"), entities=("cse_id", "nunique"))
        out = []
        for s in CAT["signals"]:
            out.append({**{k: s.get(k) for k in ["id", "name", "class", "kind", "ps_ref", "target", "dimension", "logic", "params"]},
                        "capabilities": s["capabilities"], "fired": int(fired.n.get(s["id"], 0)), "entities": int(fired.entities.get(s["id"], 0))})
        return {"signals": out, "capabilities": CAPS, "evidence_dimensions": CAT["evidence_dimensions"],
                "triangulation": CAT["triangulation"], "prioritisation": CAT["prioritisation"]}

    def data_quality(self):
        return {"scores": records(self.dq.sort_values(["cse_id", "period"])), "provenance": self.provenance_rows(),
                "issues": records(self.dq_issues.sort_values("rate", ascending=False).head(200)) if len(self.dq_issues) else []}
