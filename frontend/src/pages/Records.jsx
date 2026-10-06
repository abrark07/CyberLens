import { Link, useParams } from "react-router-dom";
import { useApi, fmtTime, minutes, num, pct, monthName } from "../api.js";
import { DIMS, ErrorBox, Loading, Panel, StatusBadge } from "../ui.jsx";

const DIM_NAME = Object.fromEntries(DIMS);
const PRIORITY = { P1: "P1 critical", P2: "P2 high", P3: "P3 medium", P4: "P4 low" };

function SignalTable({ signals, showPeriod }) {
  if (!signals?.length) return <div className="empty">No signals were raised on this record.</div>;
  return (
    <table className="data">
      <thead><tr><th>Signal</th>{showPeriod && <th>Period</th>}<th>Dimension</th><th>Observation</th><th className="num">Strength</th></tr></thead>
      <tbody>{signals.map((s) => (
        <tr key={s.signal_uid}><td><b>{s.signal_id}</b><br /><small>{s.signal_name}</small></td>{showPeriod && <td>{s.period}</td>}<td>{DIM_NAME[s.dimension] || s.dimension}</td><td>{s.rationale}</td><td className="num">{s.strength.toFixed(2)}</td></tr>
      ))}</tbody>
    </table>
  );
}

function FindingLinks({ findings }) {
  if (!findings?.length) return null;
  return (
    <div className="row">{findings.map((f) => (
      <Link key={f.finding_id} to={`/findings/${f.finding_id}`} className="btn small">{f.period ? `${f.period} ` : ""}{f.capability_name} <StatusBadge status={f.status} /></Link>
    ))}</div>
  );
}

export function CasePage() {
  const { id } = useParams();
  const { data, error, loading } = useApi(`/cases/${id}`, [id]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading what="Reconstructing case" />;
  const L = data.lifecycle; const t0 = L.opened_at ? new Date(L.opened_at) : null;
  const since = (iso) => (iso && t0 ? minutes((new Date(iso) - t0) / 60000) : null);
  return (
    <>
      <div className="crumbs"><Link to={`/entities/${L.cse_id}?period=${L.period}`}>{L.cse_id}</Link> / Case {id}</div>
      <div className="topbar">
        <div>
          <h1>Case {id}</h1>
          <p className="lead">{PRIORITY[L.priority]} {L.category} case on {L.primary_asset ? <Link to={`/assets/${L.primary_asset}`}>{L.primary_asset}</Link> : "an unknown asset"}, handled by <Link to={`/analysts/${L.assignee_id}`}>{L.assignee_id}</Link>{L.disposition ? `, closed as ${L.disposition.replace("_", " ")}` : ", still open at period end"}.</p>
        </div>
      </div>
      <FindingLinks findings={data.findings} />
      <div style={{ height: 14 }} />
      <Panel title="Reconstructed lifecycle" aside="Time from case opening">
        <div className="timeline">
          {data.stages.map((s) => (
            <div key={s.stage} className={`stage ${s.present ? "" : s.expected ? "missing" : "absent"}`}>
              <span className="pt" />
              <b>{s.stage}</b>
              <small>{s.present ? (s.stage === "Alert raised" ? fmtTime(s.at) : `+${since(s.at) ?? "—"}`) : s.expected ? "expected, missing" : "not required"}</small>
            </div>
          ))}
        </div>
        <dl className="kv" style={{ marginTop: 18 }}>
          <dt>Time to close</dt><dd>{minutes(L.time_to_close_min)} against an SLA of {minutes(L.sla_target_min)}</dd>
          <dt>Investigative steps</dt><dd>{L.n_investigative} ({L.n_deep_investigative} beyond triage){L.automated ? ", performed by automation" : ""}</dd>
          <dt>Escalation</dt><dd>{L.has_escalation ? `to ${L.escalated_to}${L.escalation_unacked ? ", never acknowledged" : `, acknowledged after ${minutes(L.escalation_ack_min)}`}` : L.escalation_expected ? "none, although expected for this case" : "not required"}</dd>
          <dt>Root cause recorded</dt><dd>{L.root_cause_recorded == null ? "—" : L.root_cause_recorded ? "Yes" : "No"}</dd>
          <dt>Remediation</dt><dd>{L.remediation_actions || "None recorded"}</dd>
          <dt>Asset</dt><dd>criticality {L.max_asset_criticality ?? "—"}{L.any_cii ? ", critical information infrastructure" : ""}, {L.environment?.toUpperCase()}</dd>
        </dl>
      </Panel>
      <div style={{ height: 18 }} />
      <div className="grid cols-2">
        <Panel title="Investigation workflow" aside={`${data.events.length} recorded actions`}>
          <table className="data"><thead><tr><th>#</th><th>When</th><th>Actor</th><th>Action</th><th>Note</th></tr></thead>
            <tbody>{data.events.map((e) => (
              <tr key={e.event_id}><td className="muted">{e.seq}</td><td className="t">{fmtTime(e.ts)}</td><td className="t">{e.actor_id}</td><td>{e.action.replace("_", " ")}</td><td>{e.note_text || ""}</td></tr>
            ))}</tbody>
          </table>
        </Panel>
        <Panel title="Signals on this case"><SignalTable signals={data.signals} /></Panel>
      </div>
      <div style={{ height: 18 }} />
      <Panel title="Source alerts" aside={`${data.alerts.length} alert${data.alerts.length === 1 ? "" : "s"}`}>
        <table className="data"><thead><tr><th>Alert</th><th>Raised</th><th>Detector</th><th>Category</th><th>ATT&CK</th><th>Severity</th><th>Control</th><th>Acknowledged</th></tr></thead>
          <tbody>{data.alerts.map((a) => (
            <tr key={a.alert_id}><td className="id">{a.alert_id}</td><td className="t">{fmtTime(a.created_at)}</td><td>{a.detector_id}</td><td>{a.category}</td><td>{a.mitre_techniques || "—"}</td><td>{a.severity}</td>
              <td><Link to={`/controls/${a.source_control_id}`}>{a.source_control_id?.split("-CT-")[1]?.toLowerCase()}</Link></td><td className="t">{fmtTime(a.acknowledged_at)}</td></tr>
          ))}</tbody>
        </table>
      </Panel>
      {data.escalations.length > 0 && <><div style={{ height: 18 }} />
        <Panel title="Escalation records"><table className="data"><thead><tr><th>Escalated</th><th>From</th><th>To</th><th>Reason</th><th>Acknowledged</th></tr></thead>
          <tbody>{data.escalations.map((x) => <tr key={x.escalation_id}><td className="t">{fmtTime(x.escalated_at)}</td><td>{x.from_tier}</td><td>{x.to_party}</td><td>{x.reason}</td><td>{x.acknowledged_at ? fmtTime(x.acknowledged_at) : <b style={{ color: "var(--corr)" }}>Never</b>}</td></tr>)}</tbody>
        </table></Panel></>}
    </>
  );
}

export function AssetPage() {
  const { id } = useParams();
  const { data, error, loading } = useApi(`/assets/${id}`, [id]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const a = data.asset;
  return (
    <>
      <div className="crumbs"><Link to={`/entities/${a.cse_id}`}>{a.cse_id}</Link> / Asset {id}</div>
      <div className="topbar"><div><h1>Asset {id}</h1>
        <p className="lead">{a.asset_type.replace("_", " ")} in the {a.environment.toUpperCase()} environment, criticality {a.criticality} of 4{a.is_cii ? ", notified critical information infrastructure" : ""}. {a.declared_monitored ? "Declared as monitored" : "Not declared as monitored"}; expected log sources: {a.expected_log_sources.replaceAll("|", ", ")}.</p></div></div>
      <FindingLinks findings={data.findings} />
      <div style={{ height: 14 }} />
      <div className="grid cols-2">
        <Panel title="Alerts by period">
          {data.alerts_by_period.length === 0 ? <div className="empty">This asset produced no alerts in any submitted period.</div> : (
            <table className="data"><thead><tr><th>Period</th><th className="num">Alerts</th><th className="num">Detectors</th></tr></thead>
              <tbody>{data.alerts_by_period.map((r) => <tr key={r.period}><td>{monthName(r.period)}</td><td className="num">{r.n}</td><td className="num">{r.detectors}</td></tr>)}</tbody></table>)}
        </Panel>
        <Panel title="Signals on this asset"><SignalTable signals={data.signals} showPeriod /></Panel>
      </div>
      {data.recent_alerts.length > 0 && <><div style={{ height: 18 }} /><Panel title="Most recent alerts">
        <table className="data"><thead><tr><th>Alert</th><th>Raised</th><th>Detector</th><th>Category</th><th>Severity</th><th>Case</th></tr></thead>
          <tbody>{data.recent_alerts.map((r) => <tr key={r.alert_id}><td className="id">{r.alert_id}</td><td className="t">{fmtTime(r.created_at)}</td><td>{r.detector_id}</td><td>{r.category}</td><td>{r.severity}</td><td>{r.case_id ? <Link to={`/cases/${r.case_id}`}>{r.case_id}</Link> : "never cased"}</td></tr>)}</tbody></table>
      </Panel></>}
    </>
  );
}

export function AnalystPage() {
  const { id } = useParams();
  const { data, error, loading } = useApi(`/analysts/${id}`, [id]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  return (
    <>
      <div className="crumbs"><Link to={`/entities/${id.split("-")[0]}`}>{id.split("-")[0]}</Link> / Analyst {id}</div>
      <div className="topbar"><div><h1>Analyst {id}</h1><p className="lead">Pseudonymous analyst identifier as submitted. Shows working patterns, not individual performance management.</p></div></div>
      <FindingLinks findings={data.findings} />
      <div style={{ height: 14 }} />
      <div className="grid cols-2">
        <Panel title="Cases closed by period">
          <table className="data"><thead><tr><th>Period</th><th className="num">Cases</th><th className="num">Median time to close</th><th className="num">Steps per case</th><th className="num">Closed as false positive</th></tr></thead>
            <tbody>{data.by_period.map((r) => <tr key={r.period}><td>{monthName(r.period)}</td><td className="num">{r.cases}</td><td className="num">{minutes(r.median_ttc)}</td><td className="num">{num(r.inv_per_case, 1)}</td><td className="num">{pct(r.fp_rate)}</td></tr>)}</tbody></table>
        </Panel>
        <Panel title="Most frequent case notes" aside="Repeated wording across unrelated cases suggests template investigations">
          <table className="data"><tbody>{data.top_notes.map((n, i) => <tr key={i}><td className="note small">{n.note_text}</td><td className="num">{n.n}×</td></tr>)}</tbody></table>
        </Panel>
      </div>
      <div style={{ height: 18 }} />
      <Panel title="Signals on this analyst"><SignalTable signals={data.signals} showPeriod /></Panel>
    </>
  );
}

export function ControlPage() {
  const { id } = useParams();
  const { data, error, loading } = useApi(`/controls/${id}`, [id]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const c = data.control;
  return (
    <>
      <div className="crumbs"><Link to={`/entities/${c.cse_id}`}>{c.cse_id}</Link> / Control {id}</div>
      <div className="topbar"><div><h1>{c.control_type.replace("_", " ").toUpperCase()} control at {c.cse_id}</h1>
        <p className="lead">Declared {c.declared_status}, deployed {c.deployed_on}, covering {c.scope_asset_types?.replaceAll("|", ", ")}.</p></div></div>
      <FindingLinks findings={data.findings} />
      <div style={{ height: 14 }} />
      <div className="grid cols-2">
        <Panel title="Alert handling by period">
          {data.by_period.length === 0 ? <div className="empty">This control produced no alerts in any submitted period.</div> : (
            <table className="data"><thead><tr><th>Period</th><th className="num">Alerts</th><th className="num">Never acknowledged</th><th className="num">Never made into a case</th></tr></thead>
              <tbody>{data.by_period.map((r) => <tr key={r.period}><td>{monthName(r.period)}</td><td className="num">{r.alerts}</td><td className="num">{pct(r.unacked)}</td><td className="num">{pct(r.uncased)}</td></tr>)}</tbody></table>)}
        </Panel>
        <Panel title="Signals on this control"><SignalTable signals={data.signals} showPeriod /></Panel>
      </div>
    </>
  );
}
