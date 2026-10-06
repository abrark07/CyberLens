import { useNavigate, useSearchParams } from "react-router-dom";
import { useApi, monthName } from "../api.js";
import { usePeriod } from "../meta.js";
import { DecisionBadge, ErrorBox, EvidenceStrip, HBar, LEVEL_LABEL, Loading, PeriodSelect, StatusBadge, StripLegend } from "../ui.jsx";

const QUEUES = [
  ["alert_sample", "Case samples", "Cases whose handling shows corroborated weaknesses, strongest evidence first."],
  ["process", "Capabilities & practice", "Capability areas and analyst practices with corroborated concerns."],
  ["control", "Controls & coverage", "Security controls and critical assets that are not effectively monitored."],
  ["alert_sample_by_entity", "Samples per entity", "The ten strongest cases for each entity, for the examiner assigned to it."],
  ["examiner_judgement", "Needs judgement", "Ambiguous or contradictory evidence. Routed to you rather than scored as risk."],
];

export default function Queues() {
  const [period, setPeriod] = usePeriod();
  const [params, setParams] = useSearchParams();
  const q = params.get("queue") || "alert_sample";
  const { data, error, loading } = useApi(period ? `/queues?period=${period}&queue=${q}&limit=200` : null, [period, q]);
  const nav = useNavigate();
  const setQ = (v) => { const n = new URLSearchParams(params); n.set("queue", v); setParams(n, { replace: true }); };
  const info = QUEUES.find((x) => x[0] === q);

  return (
    <>
      <div className="topbar">
        <div>
          <h1>Review queues</h1>
          <p className="lead">What to examine by hand in {monthName(period)}, at the four levels supervisors work at: entities, controls, processes and case samples.</p>
        </div>
        <PeriodSelect period={period} onChange={setPeriod} />
      </div>
      <div className="tabs" role="tablist">
        {QUEUES.map(([id, label]) => (
          <button key={id} role="tab" aria-selected={q === id} onClick={() => setQ(id)}>{label}<span className="n">{data?.counts?.[id] ?? ""}</span></button>
        ))}
      </div>
      <div className="row" style={{ marginBottom: 12 }}>
        <p className="muted">{info?.[2]}</p>
        <span className="spacer" />
        <StripLegend />
        <a className="btn small noprint" href={`/api/queues/export.csv?period=${period}&queue=${q}`}>Download CSV</a>
      </div>
      <ErrorBox error={error} />
      {loading ? <Loading /> : data && (
        <div className="panel">
          {data.items.length === 0 ? <div className="empty">Nothing in this queue for {monthName(period)}.</div> : (
            <table className="data">
              <thead><tr><th className="num">#</th><th>Target</th><th>Entity</th><th>Capability</th><th>Evidence</th><th>Status</th><th>Why</th><th>Priority</th><th></th></tr></thead>
              <tbody>
                {data.items.map((r) => (
                  <tr key={`${r.cse_id}-${r.rank}-${r.target_id}`} className="click" onClick={() => nav(r.finding_id ? `/findings/${r.finding_id}` : `/entities/${r.cse_id}?period=${period}`)}>
                    <td className="num muted">{r.rank}</td>
                    <td><span className="id">{r.target_id}</span><br /><small>{LEVEL_LABEL[r.level] || "Entity"}</small></td>
                    <td>{r.cse_id}</td>
                    <td>{r.capability_name || r.capability}</td>
                    <td><EvidenceStrip supporting={r.supporting_dims} contradicting={r.contradicting_dims} /></td>
                    <td><StatusBadge status={r.status} /></td>
                    <td><div className="clip">{r.why}</div></td>
                    <td style={{ width: 90 }}><HBar value={r.score} /></td>
                    <td><DecisionBadge decision={r.review} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}
