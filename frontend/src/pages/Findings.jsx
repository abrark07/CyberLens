import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useApi, num } from "../api.js";
import { usePeriod } from "../meta.js";
import { ErrorBox, EvidenceStrip, LEVEL_LABEL, Loading, PeriodSelect, STATUS_LABEL, StatusBadge, useMeta } from "../ui.jsx";

export default function Findings() {
  const meta = useMeta();
  const [period, setPeriod] = usePeriod();
  const [f, setF] = useState({ cse: "", level: "", status: "corroborated", capability: "", q: "" });
  const [page, setPage] = useState(0);
  const qs = new URLSearchParams({ period: period || "", limit: 50, offset: page * 50, ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)) });
  const { data, error, loading } = useApi(period ? `/findings?${qs}` : null, [qs.toString()]);
  const nav = useNavigate();
  const set = (k) => (e) => { setPage(0); setF({ ...f, [k]: e.target.value }); };
  return (
    <>
      <div className="topbar">
        <div><h1>All findings</h1><p className="lead">Every finding the pipeline produced, filterable by entity, level, evidence status and capability.</p></div>
        <PeriodSelect period={period} onChange={(p) => { setPage(0); setPeriod(p); }} />
      </div>
      <div className="row" style={{ marginBottom: 14 }}>
        <label className="field">Entity<select value={f.cse} onChange={set("cse")}><option value="">All</option>{meta?.entities.map((e) => <option key={e.cse_id}>{e.cse_id}</option>)}</select></label>
        <label className="field">Level<select value={f.level} onChange={set("level")}><option value="">All</option>{Object.entries(LEVEL_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label className="field">Status<select value={f.status} onChange={set("status")}><option value="">All</option>{Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label className="field">Capability<select value={f.capability} onChange={set("capability")}><option value="">All</option>{meta?.capabilities.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
        <label className="field" style={{ flex: 1, minWidth: 200 }}>Search<input type="search" value={f.q} onChange={set("q")} placeholder="Case, asset, analyst or words in the summary" /></label>
      </div>
      <ErrorBox error={error} />
      {loading ? <Loading /> : data && (
        <div className="panel">
          <header><h2>{num(data.total)} findings</h2><small>sorted by priority</small></header>
          <div className="body">
            {data.items.length === 0 ? <div className="empty">No findings match these filters.</div> : (
              <table className="data">
                <thead><tr><th>Target</th><th>Entity</th><th>Capability</th><th>Evidence</th><th>Status</th><th>Summary</th><th className="num">Score</th></tr></thead>
                <tbody>
                  {data.items.map((r) => (
                    <tr key={r.finding_id} className="click" onClick={() => nav(`/findings/${r.finding_id}`)}>
                      <td><span className="id">{r.target_id}</span><br /><small>{LEVEL_LABEL[r.level]}</small></td><td>{r.cse_id}</td><td>{r.capability_name}</td>
                      <td><EvidenceStrip supporting={r.supporting_dims} contradicting={r.contradicting_dims} /></td>
                      <td><StatusBadge status={r.status} /></td><td><div className="clip">{r.rationale}</div></td><td className="num">{r.score.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <div className="row" style={{ marginTop: 12 }}>
              <button className="btn small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
              <span className="muted">Page {page + 1} of {Math.max(1, Math.ceil(data.total / 50))}</span>
              <button className="btn small" disabled={(page + 1) * 50 >= data.total} onClick={() => setPage(page + 1)}>Next</button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
