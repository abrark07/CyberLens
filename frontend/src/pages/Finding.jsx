import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, useApi, monthName, pct } from "../api.js";
import { DecisionBadge, DIMS, ErrorBox, EvidenceStrip, HBar, LEVEL_LABEL, Loading, Panel, StatusBadge, StripLegend, TargetLink } from "../ui.jsx";

const FACTORS = [
  ["f_impact", "Impact", 1, "Severity or criticality of what is affected"],
  ["f_strength", "Evidence strength", 1, "How far the signals deviate from expectation"],
  ["f_corroboration", "Corroboration", 1, "Number of independent evidence dimensions"],
  ["f_persistence", "Persistence", 1.75, "Consecutive periods the concern has been seen"],
  ["f_dq", "Data quality", 1, "Completeness and integrity of the submission"],
];
const DIM_NAME = Object.fromEntries(DIMS);

function summaryLead(f) {
  const dims = (f.supporting_dims || "").split("|").filter(Boolean).map((d) => (DIM_NAME[d] || d).toLowerCase());
  const list = dims.length > 1 ? `${dims.slice(0, -1).join(", ")} and ${dims[dims.length - 1]}` : dims[0];
  if (f.status === "contradictory") return `The evidence on ${f.capability_name.toLowerCase()} at ${f.cse_id} points both ways and needs an examiner's judgement.`;
  return `${f.cse_id}'s ${f.capability_name.toLowerCase()} shows a concern supported by ${dims.length} independent kind${dims.length === 1 ? "" : "s"} of evidence: ${list}.`;
}

export default function Finding() {
  const { id } = useParams();
  const { data: f, error, loading, reload } = useApi(`/findings/${id}`, [id]);
  const [showAll, setShowAll] = useState(false);
  if (error) return <ErrorBox error={error} />;
  if (!f) return <Loading what="Loading finding" />;
  const entityLevel = f.level === "entity";

  return (
    <>
      <div className="crumbs"><Link to={`/queues?period=${f.period}`}>Review queues</Link> / <Link to={`/entities/${f.cse_id}?period=${f.period}`}>{f.cse_id}</Link> / {f.finding_id}</div>
      <div className="topbar">
        <div>
          <div className="row" style={{ marginBottom: 8 }}><StatusBadge status={f.status} /><DecisionBadge decision={f.reviews?.[0]?.decision} /></div>
          <h1>{f.capability_name} {entityLevel ? `at ${f.cse_id}` : <>concern on <TargetLink type={f.target_type} id={f.target_id}>{f.target_id}</TargetLink></>}</h1>
          <p className="lead">{LEVEL_LABEL[f.level]} finding for {monthName(f.period)}. Priority score {f.score.toFixed(2)}.</p>
        </div>
        <div className="row noprint">
          <a className="btn" href={`/api/findings/${f.finding_id}/pack?examiner=${encodeURIComponent((() => { try { return localStorage.getItem("cl-examiner") || "examiner"; } catch { return "examiner"; } })())}`} target="_blank" rel="noopener noreferrer">Evidence pack</a>
        {!entityLevel && <Link className="btn noprint" to={`/${f.target_type === "analyst" ? "analysts" : f.target_type + "s"}/${f.target_id}`}>Open the {f.target_type} record</Link>}
        </div>
      </div>

      <div className="grid cols-main">
        <div className="stack">
          <Panel title="Examiner's summary">
            {entityLevel ? (
              <>
                <p className="note">{summaryLead(f)}</p>
                <ul className="note small" style={{ margin: "10px 0 0", paddingLeft: 20 }}>
                  {f.evidence.filter((e) => e.counted).map((e, i) => (
                    <li key={i} style={{ marginBottom: 4 }}>{e.polarity < 0 ? "However, " : ""}{e.note.replace(/\.$/, "")}.</li>
                  ))}
                </ul>
              </>
            ) : <p className="note">{f.rationale}</p>}
          </Panel>

          <Panel title="Evidence triangulation" aside={`${f.n_supporting_dims} supporting, ${f.n_contradicting_dims} contradicting dimension${f.n_contradicting_dims === 1 ? "" : "s"}`}>
            <EvidenceStrip supporting={f.supporting_dims} contradicting={f.contradicting_dims} large />
            <div style={{ height: 14 }} />
            <StripLegend />
            {entityLevel ? (
              <table className="data" style={{ marginTop: 14 }}>
                <thead><tr><th>Dimension</th><th>Basis</th><th>Evidence</th><th className="num">Strength</th></tr></thead>
                <tbody>
                  {f.evidence.map((e, i) => (
                    <tr key={i} style={{ opacity: e.counted ? 1 : 0.55 }}>
                      <td>{e.polarity < 0 ? <b style={{ color: "var(--contra)" }}>Against: {DIM_NAME[e.dimension]}</b> : DIM_NAME[e.dimension] || e.dimension}</td>
                      <td><small>{e.basis}{!e.counted && " (same basis as a stronger item, not counted)"}</small></td>
                      <td>{e.note}</td>
                      <td className="num">{e.strength.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : f.evidence?.length > 0 && (
              <ul style={{ marginTop: 14, paddingLeft: 18 }}>{f.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
            )}
          </Panel>

          <Panel title="What would change this finding" aside="Computed from the triangulation rules, not generated text">
            <p className="note">{f.resolution.status_note}</p>
            {f.resolution.counterfactuals.length > 0 && (
              <>
                <h3 style={{ margin: "14px 0 6px" }}>Which evidence carries it</h3>
                <table className="data">
                  <thead><tr><th>If this evidence were absent</th><th>Status would become</th><th className="num">Score would be</th></tr></thead>
                  <tbody>{f.resolution.counterfactuals.map((c) => (
                    <tr key={c.dimension}><td>{c.label}</td><td>{c.weakens ? <StatusBadge status={c.status_without} /> : <span className="muted">unchanged</span>}</td><td className="num">{c.score_without.toFixed(2)} <small>(now {c.score_now.toFixed(2)})</small></td></tr>
                  ))}</tbody>
                </table>
              </>
            )}
            {f.resolution.would_clear.length > 0 && (
              <>
                <h3 style={{ margin: "14px 0 6px" }}>A record that would clear it</h3>
                <table className="data"><tbody>{f.resolution.would_clear.map((c) => (
                  <tr key={c.signal_id}><td style={{ width: 210 }}><b>{c.signal_id}</b> <small>{c.signal_name}</small></td><td>{c.evidence_to_request}</td></tr>
                ))}</tbody></table>
              </>
            )}
            {f.resolution.look_next.length > 0 && (
              <>
                <h3 style={{ margin: "14px 0 6px" }}>Not yet examined</h3>
                <ul className="note small" style={{ margin: 0, paddingLeft: 20 }}>{f.resolution.look_next.map((x) => <li key={x.dimension} style={{ marginBottom: 4 }}><b>{x.label}.</b> {x.how}</li>)}</ul>
              </>
            )}
          </Panel>

          <Panel title="Signals behind this finding" aside={f.signal_count > f.signals.length ? `showing ${f.signals.length} of ${f.signal_count}` : `${f.signal_count}`}>
            <table className="data">
              <thead><tr><th>Signal</th><th>Target</th><th>Dimension</th><th>Observation</th><th className="num">Strength</th></tr></thead>
              <tbody>
                {f.signals.slice(0, showAll ? undefined : 25).map((s) => (
                  <tr key={s.signal_uid}>
                    <td><b>{s.signal_id}</b><br /><small>{s.signal_name}</small><br /><small>{s.ps_ref}</small></td>
                    <td><TargetLink type={s.target_type} id={s.target_id} /></td>
                    <td>{DIM_NAME[s.dimension] || s.dimension}</td>
                    <td><div className="clip">{s.rationale}</div></td>
                    <td className="num">{s.strength.toFixed(2)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {f.signals.length > 25 && (
              <button className="btn small" style={{ marginTop: 10 }} onClick={() => setShowAll(!showAll)}>
                {showAll ? "Show the strongest 25" : `Show all ${f.signals.length} signals`}
              </button>
            )}
          </Panel>
        </div>

        <div className="stack">
          <ReviewPanel f={f} onSaved={reload} />
          <Panel title="Why this priority">
            <div className="stack" style={{ gap: 10 }}>
              {FACTORS.map(([k, label, max, help]) => (
                <div key={k} className="factor" title={help}><span>{label}</span><HBar value={f.score_factors[k]} max={max} /><span className="num" style={{ textAlign: "right" }}>{f.score_factors[k].toFixed(2)}</span></div>
              ))}
            </div>
            <p className="muted" style={{ fontSize: 13, marginTop: 12 }}>Score = impact × strength × corroboration × persistence × data quality, scaled to 0–1. Seen for {f.score_factors.run_periods} consecutive period{f.score_factors.run_periods > 1 ? "s" : ""}.</p>
          </Panel>
          {f.history?.length > 1 && (
            <Panel title="Across periods">
              <table className="data"><tbody>
                {f.history.map((h) => (
                  <tr key={h.period}><td>{h.finding_id === f.finding_id ? <b>{monthName(h.period)}</b> : <Link to={`/findings/${h.finding_id}`}>{monthName(h.period)}</Link>}</td><td><StatusBadge status={h.status} /></td><td className="num">{h.score.toFixed(2)}</td></tr>
                ))}
              </tbody></table>
            </Panel>
          )}
        </div>
      </div>
    </>
  );
}

function ReviewPanel({ f, onSaved }) {
  const [decision, setDecision] = useState("accept");
  const [note, setNote] = useState("");
  const [examiner, setExaminer] = useState(() => localStorage.getItem("cl-examiner") || "");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      try { localStorage.setItem("cl-examiner", examiner); } catch { /* storage unavailable */ }
      await api(`/findings/${f.finding_id}/review`, { method: "POST", body: JSON.stringify({ decision, note, examiner: examiner || "examiner" }) });
      setMsg({ ok: true, text: `Decision recorded: ${({ accept: "accepted", refine: "refined", dismiss: "dismissed" })[decision]}.` });
      setNote(""); onSaved();
    } catch (e) { setMsg({ ok: false, text: e.message }); }
    setBusy(false);
  };
  return (
    <Panel title="Examiner decision" className="noprint">
      <div className="stack" style={{ gap: 12 }}>
        <div className="row" role="radiogroup" aria-label="Decision">
          {[["accept", "Accept"], ["refine", "Refine"], ["dismiss", "Dismiss"]].map(([k, l]) => (
            <button key={k} className={`btn small ${decision === k ? "primary" : ""}`} aria-pressed={decision === k} onClick={() => setDecision(k)}>{l}</button>
          ))}
        </div>
        <label className="field">Note {decision !== "accept" && "(required)"}
          <textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder={decision === "dismiss" ? "Why is this not a concern?" : "What did you verify?"} />
        </label>
        <label className="field">Examiner<input type="text" value={examiner} onChange={(e) => setExaminer(e.target.value)} placeholder="Your name or ID" /></label>
        <button className="btn primary" disabled={busy} onClick={save}>Record decision</button>
        {msg && <div className={msg.ok ? "notice" : "error"}>{msg.text}</div>}
        {f.reviews?.length > 0 && (
          <div>
            <h3 style={{ marginBottom: 6 }}>History</h3>
            {f.reviews.map((r) => (
              <p key={r.id} style={{ fontSize: 13.5, marginBottom: 6 }}><DecisionBadge decision={r.decision} /> {r.examiner}, {new Date(r.ts).toLocaleString("en-GB")}{r.note && <><br /><span className="muted">{r.note}</span></>}</p>
            ))}
            <small>Each decision is written to the tamper-evident audit log and feeds signal calibration.</small>
          </div>
        )}
      </div>
    </Panel>
  );
}
