import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useApi, monthName, num, pct, minutes, sectorName } from "../api.js";
import { usePeriod } from "../meta.js";
import { DecisionBadge, ErrorBox, EvidenceStrip, HBar, LineChart, Loading, Panel, PeriodSelect, StatusBadge, heatColor } from "../ui.jsx";

const METRICS = {
  n_alerts: ["Alerts", (v) => num(v)], n_cases: ["Cases", (v) => num(v)], tp_rate: ["True-positive rate", pct], fp_rate: ["False-positive rate", pct],
  fast_close_rate: ["Closed unusually fast", (v) => pct(v, 1)], sla_compliance: ["Closed within SLA", pct], esc_coverage: ["Escalated when expected", pct],
  inv_missing_rate: ["No investigation recorded", (v) => pct(v, 1)], resp_missing_rate: ["True positives without response", pct],
  crit_coverage: ["Critical assets alerting", pct], crit_coverage_ot: ["Critical OT assets alerting", pct], crit_coverage_it: ["Critical IT assets alerting", pct],
  alerts_per_asset: ["Alerts per monitored asset", (v) => num(v, 2)], cases_per_analyst_day: ["Cases per analyst per day", (v) => num(v, 1)],
};

export default function Entity() {
  const { id } = useParams();
  const [period, setPeriod] = usePeriod();
  const { data: e, error, loading } = useApi(period ? `/entities/${id}?period=${period}` : null, [id, period]);
  const [cap, setCap] = useState(null);
  const nav = useNavigate();
  if (error) return <ErrorBox error={error} />;
  if (!e) return <Loading what={`Loading ${id}`} />;
  const p = e.profile;
  const capSel = cap || e.capabilities.slice().sort((a, b) => b.sri - a.sri)[0]?.capability;
  const capName = Object.fromEntries(e.capabilities.map((c) => [c.capability, c.name]));
  const fmtKpi = (k, v) => (v == null ? "—" : k.includes("(min)") ? minutes(v) : k.startsWith("Escalations") ? num(v, 2) : pct(v));

  return (
    <>
      <div className="crumbs"><Link to={`/?period=${period}`}>Overview</Link> / <Link to="/entities">Entities</Link> / {id}</div>
      <div className="topbar">
        <div>
          <h1>{id}</h1>
          <p className="lead">{sectorName(p.sector)}, size band {p.size_band}, {p.soc_model.replace("_", "-")} SOC with {p.analyst_headcount} analysts{p.ot_environment ? ", operates OT" : ""}. Submission for {monthName(period)}{e.data_quality ? `, data quality ${(e.data_quality.dq_score * 100).toFixed(0)}%` : ""}.</p>
        </div>
        <div className="row noprint" style={{ alignItems: "flex-end" }}>
          <button className="btn" onClick={() => window.print()}>Print report</button>
          <PeriodSelect period={period} onChange={setPeriod} />
        </div>
      </div>

      <div className="grid cols-main">
        <Panel title="Supervisory Risk Indicator" aside={`Rank ${e.rank} of 12 this period`}>
          <div className="row" style={{ alignItems: "baseline", gap: 14, marginBottom: 14 }}>
            <span style={{ font: "600 44px var(--serif)" }}>{e.sri?.toFixed(1)}</span>
            <span className="muted">overall, the mean of the eight capability scores below</span>
          </div>
          <div className="capbars">
            {e.capabilities.map((c) => (
              <div key={c.capability} style={{ display: "contents" }}>
                <button className="btn small" style={{ textAlign: "left", border: 0, padding: "2px 0", fontWeight: c.capability === capSel ? 700 : 500, background: "none" }} onClick={() => setCap(c.capability)}>{c.name}</button>
                <HBar value={c.sri} max={100} color={heatColor(Math.max(c.sri, 35))} />
                <b style={{ textAlign: "right" }}>{c.sri.toFixed(0)}</b>
                <span>{c.status ? <StatusBadge status={c.status} /> : <small>no capability finding</small>}</span>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Over time" aside={`Overall and ${capName[capSel] || ""}`}>
          <LineChart periods={e.trend.periods} selected={period} series={[
            { name: "overall", values: e.trend.overall, color: "#1f4a78", width: 2.5 },
            { name: capSel, values: e.trend.by_capability[capSel] || [], color: "#c7683f", dash: "5 4" },
          ]} />
          <div className="legend" style={{ marginTop: 6 }}>
            <span><svg width="18" height="6"><line x1="0" x2="18" y1="3" y2="3" stroke="#1f4a78" strokeWidth="2.5" /></svg> Overall</span>
            <span><svg width="18" height="6"><line x1="0" x2="18" y1="3" y2="3" stroke="#c7683f" strokeWidth="2" strokeDasharray="5 4" /></svg> {capName[capSel]} (select a capability to change)</span>
          </div>
        </Panel>
      </div>

      <div style={{ height: 18 }} />
      <div className="grid cols-2">
        <Panel title="What the entity reports and what its records show">
          <table className="data">
            <thead><tr><th>Measure</th><th className="num">Reported</th><th className="num">From records</th><th className="num">Gap</th></tr></thead>
            <tbody>
              {e.kpis.map((k) => (
                <tr key={k.kpi}>
                  <td>{k.kpi}</td>
                  <td className="num">{fmtKpi(k.kpi, k.reported)}</td>
                  <td className="num">{fmtKpi(k.kpi, k.observed)}</td>
                  <td className="num" style={{ color: k.flag ? "var(--corr)" : undefined, fontWeight: k.flag ? 700 : 400 }}>{k.gap == null ? "—" : `${k.gap > 0 ? "+" : ""}${(k.gap * 100).toFixed(0)}%`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted" style={{ fontSize: 13, marginTop: 10 }}>Gaps over 25% are highlighted. A self-reported figure that the submitted records contradict is an execution-gap signal.</p>
        </Panel>
        <Panel title="Operational evidence against peers" aside="Peer median across all entities">
          <table className="data">
            <thead><tr><th>Measure</th><th className="num">{id}</th><th className="num">Peers</th></tr></thead>
            <tbody>
              {e.observed.filter((o) => o.value != null).map((o) => (
                <tr key={o.metric}><td>{METRICS[o.metric]?.[0] || o.metric}</td><td className="num"><b>{METRICS[o.metric]?.[1](o.value)}</b></td><td className="num muted">{METRICS[o.metric]?.[1](o.peer_median)}</td></tr>
              ))}
            </tbody>
          </table>
        </Panel>
      </div>

      <div style={{ height: 18 }} />
      <Panel title="Capability findings" aside={`${e.entity_findings.length} this period`}>
        {e.entity_findings.length === 0 ? <div className="empty">No capability-level findings this period.</div> : (
          <table className="data">
            <thead><tr><th>Capability</th><th>Evidence</th><th>Status</th><th>Summary</th><th className="num">Score</th><th></th></tr></thead>
            <tbody>
              {e.entity_findings.map((f) => (
                <tr key={f.finding_id} className="click" onClick={() => nav(`/findings/${f.finding_id}`)}>
                  <td><b>{f.capability_name}</b></td>
                  <td><EvidenceStrip supporting={f.supporting_dims} contradicting={f.contradicting_dims} /></td>
                  <td><StatusBadge status={f.status} /></td>
                  <td><div className="clip">{f.rationale}</div></td>
                  <td className="num">{f.score.toFixed(2)}</td>
                  <td><DecisionBadge decision={f.review} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <div style={{ height: 18 }} />
      <Panel title="Case samples for manual review" aside="Strongest evidence first">
        {e.samples.length === 0 ? <div className="empty">No case-level findings strong enough to sample this period.</div> : (
          <table className="data">
            <thead><tr><th>Case</th><th>Capability</th><th>Evidence</th><th>Status</th><th>Why</th><th></th></tr></thead>
            <tbody>
              {e.samples.map((s) => (
                <tr key={s.finding_id} className="click" onClick={() => nav(`/findings/${s.finding_id}`)}>
                  <td><span className="id">{s.target_id}</span></td><td>{capName[s.capability] || s.capability}</td>
                  <td><EvidenceStrip supporting={s.supporting_dims} contradicting={s.contradicting_dims} /></td>
                  <td><StatusBadge status={s.status} /></td><td><div className="clip">{s.why}</div></td><td><DecisionBadge decision={s.review} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
