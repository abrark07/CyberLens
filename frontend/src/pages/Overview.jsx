import { Link, useNavigate } from "react-router-dom";
import { useApi, num, monthName, sectorName } from "../api.js";
import { usePeriod } from "../meta.js";
import { useMeta, ErrorBox, Loading, Panel, PeriodSelect, Sparkline, heatColor, heatInk, STATUS_LABEL } from "../ui.jsx";

const SHORT = { TD: "Detection", INV: "Investigation", ESC: "Escalation", IR: "Response", SO: "Security ops", GOV: "Governance", OD: "Discipline", CR: "Resilience" };

export default function Overview() {
  const meta = useMeta();
  const [period, setPeriod] = usePeriod();
  const { data, error, loading } = useApi(period ? `/overview?period=${period}` : null, [period]);
  const nav = useNavigate();
  if (error) return <><h1>Supervisory overview</h1><br /><ErrorBox error={error} /></>;
  if (!meta && !error) return <Loading what="Loading results" />;
  if (!data) return <Loading what="Loading overview" />;

  const caps = meta.capabilities;
  const capName = Object.fromEntries(caps.map((c) => [c.id, c.name]));
  const order = data.ranking.map((r) => r.cse_id);
  const cell = Object.fromEntries(data.heatmap.map((h) => [`${h.cse_id}|${h.capability}`, h]));
  const top = data.ranking.slice(0, 3);
  const t = data.tiles;

  return (
    <>
      <div className="topbar">
        <div>
          <h1>Who needs supervisory attention in {monthName(period)}</h1>
          <p className="lead">
            Start with {top.map((r, i) => (
              <span key={r.cse_id}>{i ? (i === top.length - 1 ? " and " : ", ") : ""}<Link to={`/entities/${r.cse_id}?period=${period}`}><b>{r.cse_id}</b></Link> ({capName[r.top_capability]?.toLowerCase()})</span>
            ))}. Ranked by the Supervisory Risk Indicator, which only counts findings backed by independent evidence.
          </p>
        </div>
        <PeriodSelect period={period} onChange={setPeriod} />
      </div>

      <div className="grid cols-main">
        <Panel title="Risk by entity and capability" aside={<span className="scale">0 <span className="bar" /> 100</span>}>
          <div className="heat" role="grid" aria-label="Supervisory Risk Indicator by entity and capability">
            <div />
            {caps.map((c) => <div key={c.id} className="h" title={c.name}>{SHORT[c.id] || c.name}</div>)}
            {order.map((cse) => {
              const r = data.ranking.find((x) => x.cse_id === cse);
              return [
                <div key={cse} className="rowlabel"><Link to={`/entities/${cse}?period=${period}`}><b>{cse}</b></Link><small>{sectorName(r.sector)}</small></div>,
                ...caps.map((c) => {
                  const h = cell[`${cse}|${c.id}`] || { sri: 0 };
                  const label = `${cse}, ${c.name}: ${h.sri.toFixed(0)}${h.status ? `, ${STATUS_LABEL[h.status].toLowerCase()} finding` : ""}`;
                  return (
                    <button key={cse + c.id} className="cell" style={{ background: heatColor(h.sri), color: heatInk(h.sri) }} title={label} aria-label={label}
                      onClick={() => nav(h.finding_id ? `/findings/${h.finding_id}` : `/entities/${cse}?period=${period}`)}>
                      {h.sri >= 1 ? h.sri.toFixed(0) : ""}
                      {h.status === "corroborated" && <span className="mk" />}
                      {h.status === "partially_corroborated" && <span className="mk p" />}
                    </button>
                  );
                }),
              ];
            })}
          </div>
          <p className="muted" style={{ fontSize: 13, marginTop: 12 }}>
            Cell colour is the risk indicator for that capability. A filled marker means a corroborated capability finding, a hollow one a partially corroborated finding. Select a cell to open its evidence.
          </p>
        </Panel>

        <Panel title="Ranking" aside="Six-month trend">
          {data.ranking.map((r) => (
            <Link key={r.cse_id} to={`/entities/${r.cse_id}?period=${period}`} className="rank">
              <span className="pos">{r.rank}</span>
              <span><b>{r.cse_id}</b> <small>{capName[r.top_capability]}</small></span>
              <Sparkline values={r.trend} highlight={meta.periods.indexOf(period)} />
              <span className="sri">{r.sri.toFixed(1)}</span>
              <span className={`delta ${r.delta > 0 ? "up" : r.delta < 0 ? "down" : ""}`}>{r.delta == null ? "" : `${r.delta > 0 ? "+" : ""}${r.delta.toFixed(1)}`}</span>
            </Link>
          ))}
        </Panel>
      </div>

      <div style={{ height: 18 }} />
      <div className="tiles" aria-label="This period at a glance">
        <div><b>{num(t.alerts)}</b><span>alerts analysed</span></div>
        <div><b>{num(t.cases)}</b><span>cases reconstructed</span></div>
        <div><b>{num(t.signals)}</b><span>signals raised</span></div>
        <div><b>{num(t.corroborated)}</b><span>corroborated findings</span></div>
        <div><b>{num(t.review_items)}</b><span><Link to={`/queues?period=${period}`}>items to review</Link>, plus {t.examiner_judgement} for judgement</span></div>
      </div>
    </>
  );
}
