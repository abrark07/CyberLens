import { useApi, pct, num } from "../api.js";
import { ErrorBox, HBar, Loading, Panel } from "../ui.jsx";

const NAMES = {
  "INJ-FASTCLOSE": "High-severity cases closed in minutes, SLA gaming", "INJ-NOESC": "Critical true positives closed without escalation",
  "INJ-TEMPLATE": "Template-driven investigation notes", "INJ-SILENT": "Critical OT assets silent but declared monitored",
  "INJ-NOTACTIC": "Whole attack categories never detected", "INJ-REPEAT": "Repeat alerts without root-cause remediation",
  "INJ-KPI-LIE": "Self-reported KPIs contradicted by records", "INJ-BULK": "Bulk closure of cases as false positives",
  "INJ-DEADCTRL": "Control deployed but its alerts ignored", "INJ-DROP": "Collection outage and activity drop",
  "INJ-ESCNORESP": "Escalations never acknowledged", "DECOY-FASTAUTO": "Decoy: legitimate fast automation",
};

export default function Validation() {
  const { data, error, loading } = useApi("/validation");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const a50 = data.alert_sampling.find((r) => r.k === 50);
  const e = data.entity_ranking;
  return (
    <>
      <div className="topbar"><div><h1>Validation against expert review</h1>
        <p className="lead">The evaluation corpus contains documented weaknesses, standing in for what an expert manual review would find. CyberLens never reads them; it is scored against them and against today's practice.</p></div></div>
      <div className="grid cols-2">
        <Panel title="Choosing cases to examine" aside="Share of sampled cases that are real weaknesses, 50 per period">
          <div className="stack" style={{ gap: 12 }}>
            {[["CyberLens queue", a50.cyberlens_precision, "#1f4a78"], ["Random sampling (current practice)", a50.random_precision, "#8a94a3"], ["Sampling SLA breaches (audit habit)", a50.audit_precision, "#8a94a3"]].map(([l, v, c]) => (
              <div key={l} className="factor" style={{ gridTemplateColumns: "230px 1fr 60px" }}><span>{l}</span><HBar value={v} color={c} /><b style={{ textAlign: "right" }}>{pct(v, 1)}</b></div>
            ))}
          </div>
        </Panel>
        <Panel title="Ranking entities" aside="AUC: chance of ranking a weak entity-period above a clean one">
          <div className="stack" style={{ gap: 12 }}>
            {[["CyberLens risk indicator", e.cyberlens_sri.auc, "#1f4a78"], ["KPI dashboard from records", e.kpi_dashboard_observed.auc, "#8a94a3"], ["KPI dashboard as self-reported", e.kpi_dashboard_reported.auc, "#8a94a3"]].map(([l, v, c]) => (
              <div key={l} className="factor" style={{ gridTemplateColumns: "230px 1fr 60px" }}><span>{l}</span><HBar value={v} color={c} /><b style={{ textAlign: "right" }}>{v.toFixed(2)}</b></div>
            ))}
            <small>0.50 is chance. Self-reported KPIs rank worse than chance: entities that misreport look best on paper.</small>
          </div>
        </Panel>
      </div>
      <div style={{ height: 18 }} />
      <Panel title="Detection by weakness" aside="Corroborated plus partially corroborated is what reaches a review queue">
        <table className="data">
          <thead><tr><th>Weakness</th><th>Entities</th><th>Level</th><th className="num">Targets</th><th className="num">Raised a signal</th><th className="num">Corroborated</th><th className="num">Partially</th><th className="num">Contradictory</th></tr></thead>
          <tbody>{data.weakness_detection.map((w) => (
            <tr key={w.injection + w.target_level}>
              <td>{NAMES[w.injection] || w.injection}</td><td>{w.cses}</td><td>{w.target_level}</td><td className="num">{w.targets}</td>
              <td className="num">{pct(w.detected_by_a_signal)}</td><td className="num"><b>{pct(w.corroborated)}</b></td><td className="num">{pct(w.partially_corroborated)}</td><td className="num">{pct(w.contradictory)}</td>
            </tr>
          ))}</tbody>
        </table>
        <p className="muted" style={{ fontSize: 13, marginTop: 10 }}>The decoy is healthy automation: fast closures that are fully documented. The correct outcome is contradictory evidence routed to an examiner, not a reported weakness.</p>
      </Panel>
      <div style={{ height: 18 }} />
      <Advanced data={data} />
      <div style={{ height: 18 }} />
      <div className="grid cols-2">
        <Panel title="Review sample size and recall" aside="Per period, averaged">
          <table className="data"><thead><tr><th className="num">Cases sampled</th><th className="num">CyberLens precision</th><th className="num">CyberLens recall</th><th className="num">Random recall</th></tr></thead>
            <tbody>{data.alert_sampling.map((r) => <tr key={r.k}><td className="num">{r.k}</td><td className="num">{pct(r.cyberlens_precision, 1)}</td><td className="num">{pct(r.cyberlens_recall, 1)}</td><td className="num">{pct(r.random_recall, 2)}</td></tr>)}</tbody></table>
        </Panel>
        <Panel title="Workload">
          <dl className="kv">
            <dt>Alerts analysed</dt><dd>{data.workload.alerts_analysed.toLocaleString("en-IN")}</dd>
            <dt>Cases analysed</dt><dd>{data.workload.cases_analysed.toLocaleString("en-IN")}</dd>
            <dt>Signals raised</dt><dd>{data.workload.signals.toLocaleString("en-IN")}</dd>
            <dt>Corroborated findings</dt><dd>{data.workload.corroborated_findings.toLocaleString("en-IN")}</dd>
            <dt>Items to review per period</dt><dd>{data.workload.review_items_per_period} plus {data.workload.examiner_judgement_items_per_period} for judgement</dd>
          </dl>
          <p className="muted" style={{ fontSize: 13, marginTop: 12 }}>{data.organic_entity_findings.length} corroborated findings come from patterns already in the real data rather than from the documented weaknesses. They are reported as additional supervisory insight.</p>
        </Panel>
      </div>
    </>
  );
}

const METHODS = [["cyberlens_score", "CyberLens, with triangulation", "#1f4a78"], ["impact_x_strength", "Same signals plus severity, no corroboration", "#8a94a3"],
  ["signal_strength_only", "Strongest raw signal only, as an anomaly detector would", "#8a94a3"]];
const EFFORT = [["cyberlens_score", "CyberLens ranking"], ["signal_strength_only", "Strongest raw signal only"], ["random_sampling", "Random sampling (current practice)"], ["audit_heuristic", "Sampling SLA breaches (audit habit)"]];

function Advanced({ data }) {
  const ab = Object.fromEntries(data.ablation.filter((r) => r.k === 50).map((r) => [r.method, r]));
  const eff = Object.fromEntries((data.effort_to_recall || []).map((r) => [`${r.method}|${r.target_recall}`, r]));
  const cell = (m, t) => { const r = eff[`${m}|${t}`]; return !r || r.median_cases_to_review == null ? "not reached" : `${Math.round(r.median_cases_to_review).toLocaleString("en-IN")} (${pct(r.median_share_of_cases, r.median_share_of_cases < 0.1 ? 1 : 0)} of cases)`; };
  const d = data.decoy, sm = data.sampling, rb = data.robustness;
  return (
    <>
      <div className="grid cols-2">
        <Panel title="What triangulation adds" aside="Share of the top 50 cases that are real weaknesses">
          <div className="stack" style={{ gap: 12 }}>
            {METHODS.map(([k, l, c]) => <div key={k} className="factor" style={{ gridTemplateColumns: "250px 1fr 60px" }}><span>{l}</span><HBar value={ab[k].precision} color={c} /><b style={{ textAlign: "right" }}>{pct(ab[k].precision, 0)}</b></div>)}
            <small>Same signals, ranked three ways. Requiring independent corroboration is what makes the queue trustworthy.</small>
            {d && <small><b>Decoy test.</b> {num(d.decoy_cases)} legitimate fast-automation cases trip a single-signal detector ({num(d.raised_a_signal)} raised a signal). CyberLens reported {d.flagged_actionable_by_cyberlens} as weaknesses and sent {num(d.routed_to_examiner_as_contradictory)} to an examiner as contradictory.</small>}
          </div>
        </Panel>
        <Panel title="Examiner effort" aside="Median cases to review per month to find the weaknesses">
          <table className="data"><thead><tr><th>Method</th><th className="num">To find half</th><th className="num">To find 80%</th></tr></thead>
            <tbody>{EFFORT.map(([k, l]) => <tr key={k}><td>{l}</td><td className="num">{cell(k, 0.5)}</td><td className="num">{cell(k, 0.8)}</td></tr>)}</tbody></table>
        </Panel>
      </div>
      {(sm || rb) && <div style={{ height: 18 }} />}
      <div className="grid cols-2">
        {rb && (
          <Panel title="Do the results survive different thresholds?" aside="Every detector threshold scaled together, whole analysis re-run">
            <table className="data compact"><thead><tr><th className="num">Scale</th><th className="num">Entity AUC</th><th className="num">Rank agreement</th><th className="num">Same top 3</th><th className="num">Weaknesses found</th></tr></thead>
              <tbody>{rb.scales.map((r) => <tr key={r.scale} style={r.scale === 1 ? { fontWeight: 600 } : undefined}><td className="num">{r.scale === 1 ? "as shipped" : `×${r.scale}`}</td><td className="num">{r.entity_auc.toFixed(2)}</td><td className="num">{r.rank_spearman.toFixed(2)}</td><td className="num">{pct(r.top3_overlap)}</td><td className="num">{pct(r.weaknesses_actionable)}</td></tr>)}</tbody></table>
            <small>Rank agreement is the Spearman correlation of the entity ranking with the shipped settings, averaged over months.</small>
          </Panel>
        )}
        {sm && (
          <Panel title="Checking the blind spots" aside={`${sm.entity_periods} entity-months`}>
            <dl className="kv">
              <dt>Sample per entity-month</dt><dd>{Math.round(sm.median_sample_size)} unflagged cases, for {pct(sm.confidence)} confidence at {pct(sm.tolerable_rate)}</dd>
              <dt>Weaknesses among unflagged cases</dt><dd>median {pct(sm.median_unflagged_miss_rate, 2)}, worst {pct(sm.max_unflagged_miss_rate, 2)}</dd>
              <dt>Clean samples with a valid bound</dt><dd>{sm.clean_samples_whose_bound_holds} of {sm.clean_samples}</dd>
            </dl>
            <small>No entity-month actually reached the {pct(sm.tolerable_rate)} level, so the sample's detection power rests on its sizing arithmetic, not on an observed catch.</small>
          </Panel>
        )}
      </div>
    </>
  );
}
