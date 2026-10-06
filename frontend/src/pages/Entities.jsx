import { useNavigate } from "react-router-dom";
import { useApi, monthName, sectorName } from "../api.js";
import { usePeriod } from "../meta.js";
import { ErrorBox, Loading, PeriodSelect, Sparkline, heatColor, heatInk, useMeta } from "../ui.jsx";

export default function Entities() {
  const meta = useMeta();
  const [period, setPeriod] = usePeriod();
  const { data, error, loading } = useApi(period ? `/overview?period=${period}` : null, [period]);
  const nav = useNavigate();
  if (error) return <ErrorBox error={error} />;
  if (!data || !meta) return <Loading />;
  const cap = Object.fromEntries(meta.capabilities.map((c) => [c.id, c.name]));
  const bySector = {};
  data.ranking.forEach((r) => (bySector[r.sector] ||= []).push(r));
  return (
    <>
      <div className="topbar">
        <div><h1>Critical Sector Entities</h1><p className="lead">{data.ranking.length} entities submitted for {monthName(period)}, grouped by sector. Peers within a sector are compared directly.</p></div>
        <PeriodSelect period={period} onChange={setPeriod} />
      </div>
      <div className="stack">
        {Object.entries(bySector).map(([sec, rows]) => (
          <section key={sec} className="panel">
            <header><h2>{sectorName(sec)}</h2><small>{rows.length} entities</small></header>
            <div className="body">
              <table className="data">
                <thead><tr><th>Entity</th><th>Size</th><th className="num">Risk indicator</th><th>Trend</th><th>Highest capability concern</th><th className="num">Rank</th></tr></thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.cse_id} className="click" onClick={() => nav(`/entities/${r.cse_id}?period=${period}`)}>
                      <td><b>{r.cse_id}</b></td><td>{r.size_band}</td>
                      <td className="num"><span style={{ background: heatColor(r.sri), color: heatInk(r.sri), padding: "2px 8px", borderRadius: 4, fontWeight: 600 }}>{r.sri.toFixed(1)}</span></td>
                      <td><Sparkline values={r.trend} highlight={meta.periods.indexOf(period)} /></td>
                      <td>{cap[r.top_capability]} ({r.sri_max.toFixed(0)})</td><td className="num">{r.rank}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        ))}
      </div>
    </>
  );
}
