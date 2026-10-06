import { useState } from "react";
import { Link } from "react-router-dom";
import { useApi, monthName, num, pct } from "../api.js";
import { usePeriod } from "../meta.js";
import { ErrorBox, Loading, Panel, PeriodSelect } from "../ui.jsx";

const RATES = [[0.1, "10%"], [0.05, "5%"], [0.02, "2%"], [0.01, "1%"]];
const CONFS = [[0.9, "90%"], [0.95, "95%"], [0.99, "99%"]];

export default function Sampling() {
  const [period, setPeriod] = usePeriod();
  const [p, setP] = useState(0.05);
  const [conf, setConf] = useState(0.95);
  const [open, setOpen] = useState(null);
  const { data, error } = useApi(period ? `/sampling?period=${period}&p=${p}&confidence=${conf}` : null, [period, p, conf]);
  const detail = useApi(open && period ? `/sampling/${open}?period=${period}&p=${p}&confidence=${conf}` : null, [open, period, p, conf]);
  const t = data?.entities;
  return (
    <>
      <div className="topbar">
        <div>
          <h1>Assurance sampling</h1>
          <p className="lead">A ranked queue shows what CyberLens found. It cannot show what it missed. For every entity, a random sample of the cases CyberLens did <i>not</i> flag lets an examiner measure that, with a stated confidence.</p>
        </div>
        <PeriodSelect period={period} onChange={setPeriod} />
      </div>
      <Panel title="How to read this">
        <div className="grid cols-2">
          <p className="note">If <b>{pct(p)} or more</b> of an entity's unflagged cases had a weakness, a sample of the size shown below would contain at least one with <b>{pct(conf)} probability</b>. If the examiner reviews the sample and finds none, they can state that fewer than the shown share of unflagged cases are affected, at that confidence.</p>
          <div className="row noprint" style={{ alignItems: "end" }}>
            <label className="field">Weakness rate to detect<select value={p} onChange={(e) => setP(Number(e.target.value))}>{RATES.map(([v, l]) => <option key={v} value={v}>{l} of cases</option>)}</select></label>
            <label className="field">Confidence<select value={conf} onChange={(e) => setConf(Number(e.target.value))}>{CONFS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
          </div>
        </div>
      </Panel>
      <div style={{ height: 18 }} />
      <ErrorBox error={error} />
      {!t ? <Loading /> : (
        <Panel title={`Samples for ${monthName(period)}`} aside="Click an entity to see its sample">
          <table className="data">
            <thead><tr><th>Entity</th><th className="num">Cases</th><th className="num">Flagged for review</th><th className="num">Needs judgement</th><th className="num">Unflagged</th><th className="num">Sample size</th><th className="num">Clean sample means</th></tr></thead>
            <tbody>{t.map((r) => (
              <tr key={r.cse_id} className="click" onClick={() => setOpen(open === r.cse_id ? null : r.cse_id)} style={open === r.cse_id ? { background: "var(--sel, #eef3f9)" } : undefined}>
                <td><b>{r.cse_id}</b></td><td className="num">{num(r.cases)}</td><td className="num">{num(r.flagged)}</td><td className="num">{num(r.judgement)}</td><td className="num">{num(r.unflagged)}</td>
                <td className="num"><b>{num(r.sample_size)}</b></td><td className="num">under {pct(r.bound_if_clean, 1)} affected</td>
              </tr>
            ))}</tbody>
          </table>
          <p className="muted" style={{ fontSize: 13, marginTop: 10 }}>{data.method}</p>
        </Panel>
      )}
      {open && (
        <>
          <div style={{ height: 18 }} />
          {detail.error ? <ErrorBox error={detail.error} /> : !detail.data ? <Loading /> : (
            <Panel title={`${open}: ${detail.data.sample_size} cases to review`} aside={`seed ${detail.data.seed}; the same cases every time`}>
              <div className="row" style={{ marginBottom: 10 }}>
                <span className="muted">Severity mix: {Object.entries(detail.data.severity_mix).map(([k, v]) => `${v} ${k}`).join(", ")}</span>
                <span className="spacer" />
                <a className="btn small noprint" href={`/api/sampling/${open}/export.csv?period=${period}&p=${p}&confidence=${conf}`}>Download CSV</a>
              </div>
              <table className="data">
                <thead><tr><th className="num">#</th><th>Case</th><th>Severity</th><th>Priority</th></tr></thead>
                <tbody>{detail.data.cases.slice(0, 60).map((c) => (
                  <tr key={c.case_id}><td className="num muted">{c.order}</td><td><Link to={`/cases/${c.case_id}`}><span className="id">{c.case_id}</span></Link></td><td>{c.severity}</td><td>{c.priority}</td></tr>
                ))}</tbody>
              </table>
              {detail.data.cases.length > 60 && <p className="muted" style={{ fontSize: 13, marginTop: 8 }}>Showing the first 60 of {detail.data.cases.length}. The CSV has all of them.</p>}
            </Panel>
          )}
        </>
      )}
    </>
  );
}
