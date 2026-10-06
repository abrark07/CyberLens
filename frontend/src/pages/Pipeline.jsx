import { useEffect, useRef, useState } from "react";
import { api, useApi, pct } from "../api.js";
import { ErrorBox, Loading, Panel } from "../ui.jsx";

export default function Pipeline({ onResults }) {
  const info = useApi("/pipeline");
  const dq = useApi("/data-quality");
  const audit = useApi("/audit?limit=8");
  const [job, setJob] = useState(null);
  const [err, setErr] = useState(null);
  const logRef = useRef(null);
  const wasRunning = useRef(false);

  // poll while a run is in progress
  useEffect(() => {
    let timer;
    const tick = () => api("/pipeline/status").then((s) => {
      setJob(s);
      if (s.state === "running") { wasRunning.current = true; timer = setTimeout(tick, 1000); }
      else if (wasRunning.current) { wasRunning.current = false; onResults?.(); info.reload(); dq.reload(); audit.reload(); }
    }).catch(() => {});
    tick();
    return () => clearTimeout(timer);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.run_id, job?.state === "running"]);
  useEffect(() => { if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }, [job?.log?.length]);

  const run = async (stages) => {
    setErr(null);
    try { const j = await api("/pipeline/run", { method: "POST", body: JSON.stringify({ stages }) }); setJob(j); }
    catch (e) { setErr(e); }
  };
  if (info.loading) return <Loading />;
  if (info.error) return <ErrorBox error={info.error} />;
  const p = info.data; const running = job?.state === "running";
  const analysis = p.stages.filter((s) => s.id !== "corpus").map((s) => s.id);
  const stageState = Object.fromEntries((job?.stages || []).map((s) => [s.id, s]));

  return (
    <>
      <div className="topbar">
        <div>
          <h1>Pipeline & data</h1>
          <p className="lead">Load periodic submissions from Critical Sector Entities and run the analysis. Everything runs on this machine; nothing is sent elsewhere.</p>
        </div>
      </div>
      <ErrorBox error={err} />
      <div className="grid cols-main">
        <div className="stack">
          <Panel title="Analysis run" aside={job?.state && job.state !== "idle" ? `Last run ${job.state}${job.finished_at ? ` at ${job.finished_at.replace("T", " ")}` : ""}` : "Not run yet"}>
            <div className="row" style={{ marginBottom: 14 }}>
              <button className="btn primary" disabled={running} onClick={() => run(analysis)}>{running ? "Running…" : "Run analysis"}</button>
              <button className="btn" disabled={running} onClick={() => run(analysis.slice(analysis.indexOf("signals")))}>Re-run from signal detection</button>
              {p.corpus_available && <button className="btn" disabled={running} onClick={() => run(["corpus", ...analysis])}>Rebuild demo corpus and run</button>}
            </div>
            <div className="stages">
              {p.stages.filter((s) => s.id !== "corpus" || stageState.corpus).map((s) => {
                const st = stageState[s.id];
                return (
                  <div key={s.id} className={`stg ${st?.state || ""}`}>
                    <span className="ico" aria-hidden="true" />
                    <div><b>{s.name}</b><br /><small>{s.help}</small></div>
                    <small>{st?.state === "done" ? `${st.seconds}s` : st?.state === "running" ? "running" : st?.state === "failed" ? "failed" : st?.state === "skipped" ? "skipped" : ""}</small>
                  </div>
                );
              })}
            </div>
            {job?.error && <div className="error" style={{ marginTop: 12 }}>{job.error}</div>}
            {(job?.log?.length || job?.log_tail?.length) ? <pre className="log" ref={logRef} style={{ marginTop: 14 }}>{(job.log || job.log_tail).join("\n")}</pre> : null}
          </Panel>
          <Upload submissions={p.submissions} onDone={() => info.reload()} disabled={running} />
        </div>
        <div className="stack">
          <Panel title="Submissions on file" aside={`${p.submissions.length} entity-periods, data quality %`}>
            <SubmissionGrid subs={p.submissions} dq={dq.data?.scores || []} prov={dq.data?.provenance || []} />
          </Panel>
          <Panel title="Audit log" aside="Hash-chained, tamper-evident">
            {audit.data ? (
              <>
                <p style={{ marginBottom: 10 }}>{audit.data.valid
                  ? <><span className="dot" style={{ background: "#2f6b4f" }} />Chain intact: {audit.data.entries} entries verified.</>
                  : <b style={{ color: "var(--corr)" }}>Chain broken after entry {audit.data.verified_entries}. Records may have been altered.</b>}</p>
                <table className="data"><tbody>{audit.data.recent.map((r) => (
                  <tr key={r.hash}><td><small>{r.ts.replace("T", " ")}</small></td><td>{r.kind.replace("_", " ")}</td><td><small className="id">{r.hash.slice(0, 10)}</small></td></tr>
                ))}</tbody></table>
              </>
            ) : <Loading />}
          </Panel>
          <Panel title="Recent runs">
            {p.history.length === 0 ? <div className="empty">No runs yet.</div> : (
              <table className="data"><tbody>{p.history.slice(0, 8).map((h) => (
                <tr key={h.run_id}><td><small>{h.started_at.replace("T", " ")}</small></td><td>{h.state}</td><td><small>{h.stages.map((s) => s.id).join(", ")}</small></td></tr>
              ))}</tbody></table>
            )}
          </Panel>
        </div>
      </div>
    </>
  );
}

const PROV = {
  verified: ["✓", "var(--ok)", "Signed by the entity; files match the signed manifest"],
  unregistered_key: ["?", "var(--part)", "Files match the manifest, but the signing key is not registered"],
  hash_mismatch: ["!", "var(--corr)", "A file changed after the entity signed it"],
  signature_invalid: ["!", "var(--corr)", "The signature does not verify"],
};

function SubmissionGrid({ subs, dq, prov }) {
  if (!subs.length) return <div className="empty">No submissions yet. Upload one below.</div>;
  const cses = [...new Set(subs.map((s) => s.cse_id))]; const periods = [...new Set(subs.map((s) => s.period))].sort();
  const has = new Set(subs.map((s) => `${s.cse_id}|${s.period}`));
  const score = Object.fromEntries(dq.map((d) => [`${d.cse_id}|${d.period}`, d.dq_score]));
  const pv = Object.fromEntries(prov.map((d) => [`${d.cse_id}|${d.period}`, d]));
  const nSigned = prov.filter((d) => d.status === "verified").length;
  return (
    <div className="scroll-x"><p className="muted" style={{ fontSize: 13, marginBottom: 8 }}>Cell = data quality score. <b style={{ color: "var(--ok)" }}>✓</b> signed by the entity and unchanged ({nSigned} of {subs.length}), <b style={{ color: "var(--corr)" }}>!</b> changed after signing.</p><table className="data compact">
      <thead><tr><th>Entity</th>{periods.map((p) => <th key={p} className="num">{p.slice(2)}</th>)}</tr></thead>
      <tbody>{cses.map((c) => (
        <tr key={c}><td><b>{c}</b></td>{periods.map((p) => {
          const k = `${c}|${p}`; const s = score[k];
          const pr = PROV[pv[k]?.status];
          return <td key={p} className="num" title={s != null ? `Data quality ${pct(s)}${pr ? `. ${pr[2]}` : ""}` : has.has(k) ? "Not yet ingested" : "No submission"}>
            {!has.has(k) ? <span className="muted">—</span> : s == null ? <small>new</small> : <><span style={{ color: s >= 0.95 ? "var(--ok)" : s >= 0.6 ? "var(--part)" : "var(--corr)", fontWeight: 600 }}>{Math.round(s * 100)}</span>{pr && <b style={{ color: pr[1], marginLeft: 3 }}>{pr[0]}</b>}</>}
          </td>;
        })}</tr>
      ))}</tbody>
    </table></div>
  );
}

function Upload({ onDone, disabled }) {
  const [cse, setCse] = useState(""); const [period, setPeriod] = useState("");
  const [files, setFiles] = useState([]); const [msg, setMsg] = useState(null);
  const submit = async (e) => {
    e.preventDefault(); setMsg(null);
    const fd = new FormData(); fd.append("cse_id", cse); fd.append("period", period);
    [...files].forEach((f) => fd.append("files", f));
    try {
      const r = await api("/submissions", { method: "POST", body: fd });
      setMsg({ ok: true, text: `Saved ${r.saved.length} file${r.saved.length === 1 ? "" : "s"} for ${r.cse_id} ${r.period}.${r.missing_tables.length ? ` Still missing: ${r.missing_tables.join(", ")}.` : ""}${r.rejected.length ? ` Ignored: ${r.rejected.join(", ")}.` : ""} Run the analysis to include it.` });
      onDone();
    } catch (err) { setMsg({ ok: false, text: err.message }); }
  };
  return (
    <Panel title="Add a submission">
      <form onSubmit={submit} className="stack" style={{ gap: 12 }}>
        <p className="muted" style={{ fontSize: 14 }}>One file per table: alerts, cases, investigation_events, escalations, dispositions, assets, controls and cse_profile, as CSV, CSV.gz, JSON or JSONL. A ZIP containing them also works.</p>
        <div className="row">
          <label className="field">Entity ID<input type="text" value={cse} onChange={(e) => setCse(e.target.value)} placeholder="CSE13" required /></label>
          <label className="field">Period<input type="text" value={period} onChange={(e) => setPeriod(e.target.value)} placeholder="2026-10" pattern="20[0-9]{2}-[0-9]{2}" required /></label>
          <label className="field" style={{ flex: 1 }}>Files<input type="file" multiple onChange={(e) => setFiles(e.target.files)} required /></label>
        </div>
        <div><button className="btn primary" disabled={disabled}>Upload submission</button></div>
        {msg && <div className={msg.ok ? "notice" : "error"}>{msg.text}</div>}
      </form>
    </Panel>
  );
}
