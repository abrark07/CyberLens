import { Link } from "react-router-dom";
import { useApi, pct } from "../api.js";
import { DecisionBadge, ErrorBox, Loading, Panel } from "../ui.jsx";

export default function Reviews() {
  const { data, error, loading } = useApi("/reviews");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  return (
    <>
      <div className="topbar"><div><h1>Examiner decisions</h1>
        <p className="lead">Every accept, refine or dismiss decision on a finding. Agreement per signal shows which detectors examiners trust, and guides recalibration of thresholds.</p></div></div>
      <div className="grid cols-main">
        <Panel title="Decisions" aside={`${data.reviews.length} recorded`}>
          {data.reviews.length === 0 ? <div className="empty">No decisions yet. Open a finding from a review queue and record whether you accept it.</div> : (
            <table className="data"><thead><tr><th>When</th><th>Finding</th><th>Entity</th><th>Decision</th><th>Examiner</th><th>Note</th></tr></thead>
              <tbody>{data.reviews.map((r) => (
                <tr key={r.id}><td className="t"><small>{r.ts.replace("T", " ")}</small></td><td><Link to={`/findings/${r.finding_id}`}>{r.finding_id}</Link></td><td>{r.cse_id} {r.period}</td>
                  <td><DecisionBadge decision={r.decision} /></td><td>{r.examiner}</td><td>{r.note}</td></tr>
              ))}</tbody></table>
          )}
        </Panel>
        <Panel title="Agreement by signal">
          {data.calibration.length === 0 ? <div className="empty">Appears once decisions are recorded.</div> : (
            <table className="data"><thead><tr><th>Signal</th><th className="num">Reviews</th><th className="num">Accepted</th><th className="num">Dismissed</th><th className="num">Agreement</th></tr></thead>
              <tbody>{data.calibration.map((c) => (
                <tr key={c.signal_id}><td><b>{c.signal_id}</b></td><td className="num">{c.reviews}</td><td className="num">{c.accept}</td><td className="num">{c.dismiss}</td>
                  <td className="num" style={{ color: c.agreement < 0.5 ? "var(--corr)" : undefined }}>{pct(c.agreement)}</td></tr>
              ))}</tbody></table>
          )}
        </Panel>
      </div>
    </>
  );
}
