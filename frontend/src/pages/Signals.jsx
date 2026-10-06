import { useApi, num } from "../api.js";
import { ErrorBox, Loading, Panel, StatusBadge } from "../ui.jsx";

const CLASS = { execution_gap: "Execution gaps", negative_space: "Negative space", anomaly: "Anomalies and unknown indicators", peer_deviation: "Peer deviation", data_quality: "Data quality" };
const CLASS_HELP = {
  execution_gap: "Controls and reported capability look effective, but the operational evidence says otherwise.",
  negative_space: "Evidence that should exist given the entity's estate and its peers, but is absent.",
  anomaly: "Statistical detectors for patterns no rule anticipates. They never become findings on their own.",
  peer_deviation: "Comparison with entities in the same sector, falling back to all entities when the group is small.",
  data_quality: "Submission completeness and integrity. Lowers confidence; never raises risk by itself.",
};

export default function Signals() {
  const { data, error, loading } = useApi("/signals/catalog");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const groups = {};
  data.signals.forEach((s) => (groups[s.class] ||= []).push(s));
  return (
    <>
      <div className="topbar"><div><h1>Method and signals</h1>
        <p className="lead">How CyberLens turns submissions into findings: signals detect, triangulation tests them against independent evidence, and only corroborated concerns drive the risk indicator.</p></div></div>
      <div className="grid cols-2">
        <Panel title="From signal to finding">
          <ol style={{ paddingLeft: 20, margin: 0, lineHeight: 1.7 }}>
            <li>Each detector raises a <b>signal</b>: one observation with its evidence dimension, strength and rationale.</li>
            <li>Signals on the same target and capability form a <b>finding</b>.</li>
            <li>The finding is checked across independent <b>evidence dimensions</b>. One underlying measurement can support only one dimension, so correlated signals are not double counted.</li>
            <li>It is labelled by how well the evidence agrees, then scored for prioritisation.</li>
          </ol>
        </Panel>
        <Panel title="Evidence status">
          <table className="data"><tbody>
            {Object.entries(data.triangulation.status).map(([k, v]) => <tr key={k}><td><StatusBadge status={k} /></td><td>{v}</td></tr>)}
          </tbody></table>
          <p className="muted" style={{ fontSize: 13, marginTop: 10 }}>{data.triangulation.routing}</p>
        </Panel>
      </div>
      <div style={{ height: 18 }} />
      <Panel title="Evidence dimensions">
        <table className="data"><tbody>{Object.entries(data.evidence_dimensions).map(([k, v]) => <tr key={k}><td style={{ width: 140 }}><b>{k.replace("_", " ")}</b></td><td>{v}</td></tr>)}</tbody></table>
      </Panel>
      {Object.entries(groups).map(([cls, sigs]) => (
        <div key={cls}><div style={{ height: 18 }} />
          <Panel title={CLASS[cls]} aside={CLASS_HELP[cls]}>
            <table className="data">
              <thead><tr><th>Signal</th><th>Problem statement</th><th>Applies to</th><th>Dimension</th><th>Capabilities</th><th>How it is detected</th><th className="num">Raised</th></tr></thead>
              <tbody>{sigs.map((s) => (
                <tr key={s.id}>
                  <td><b>{s.id}</b><br />{s.name}<br /><small>{s.kind === "known" ? "Known indicator" : "Unknown indicator (statistical)"}</small></td>
                  <td>{s.ps_ref}</td><td>{s.target}</td><td>{s.dimension}</td>
                  <td><small>{Object.entries(s.capabilities).map(([c, w]) => `${data.capabilities[c]}${w < 1 ? ` (${w})` : ""}`).join(", ")}</small></td>
                  <td><small>{s.logic}</small></td>
                  <td className="num">{num(s.fired)}<br /><small>{s.entities} entities</small></td>
                </tr>
              ))}</tbody>
            </table>
          </Panel>
        </div>
      ))}
    </>
  );
}
