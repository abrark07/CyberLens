import { createContext, useContext } from "react";
import { Link } from "react-router-dom";

export const MetaContext = createContext(null);
export const useMeta = () => useContext(MetaContext);

export const DIMS = [
  ["process", "Process"], ["lifecycle", "Lifecycle"], ["peer", "Peer"], ["temporal", "Temporal"],
  ["coverage", "Coverage"], ["declared", "Declared"], ["data_quality", "Data quality"],
];
export const STATUS_LABEL = {
  corroborated: "Corroborated", partially_corroborated: "Partially corroborated", ambiguous: "Ambiguous", contradictory: "Contradictory",
};
export const LEVEL_LABEL = { entity: "Capability area", case: "Case", asset: "Asset", analyst: "Analyst", control: "Control" };

export function StatusBadge({ status }) {
  if (!status) return null;
  return <span className={`badge ${status}`}>{STATUS_LABEL[status] || status}</span>;
}

export function DecisionBadge({ decision }) {
  if (!decision) return null;
  const label = { accept: "Accepted", refine: "Refined", dismiss: "Dismissed" }[decision];
  return <span className={`badge decision ${decision}`}>{label}</span>;
}

function parseDims(s) {
  const own = new Set(), ctx = new Set();
  (s || "").split("|").filter(Boolean).forEach((d) => {
    if (d.endsWith("(context)")) ctx.add(d.replace("(context)", "")); else own.add(d);
  });
  return { own, ctx };
}

/** One cell per evidence dimension: filled = supports, dashed = context inherited from the entity, indigo = contradicts. */
export function EvidenceStrip({ supporting, contradicting, large = false }) {
  const { own, ctx } = parseDims(supporting);
  const con = new Set((contradicting || "").split("|").filter(Boolean));
  const cls = (d) => (con.has(d) ? "x" : own.has(d) ? "s" : ctx.has(d) ? "c" : "");
  const title = DIMS.map(([d, l]) => `${l}: ${con.has(d) ? "contradicts" : own.has(d) ? "supports" : ctx.has(d) ? "context" : "—"}`).join("\n");
  if (!large) return <span className="strip" title={title} aria-label={title}>{DIMS.map(([d]) => <i key={d} className={cls(d)} />)}</span>;
  return (
    <div className="strip large" aria-label={title}>
      {DIMS.map(([d, l]) => (
        <div key={d} className={`cell ${cls(d) ? "on" : ""}`}><i className={cls(d)} /><span>{l}{cls(d) === "x" ? " (against)" : cls(d) === "c" ? " (context)" : ""}</span></div>
      ))}
    </div>
  );
}

export function StripLegend() {
  return (
    <div className="legend">
      <span><span className="strip"><i className="s" /></span> supports</span>
      <span><span className="strip"><i className="c" /></span> entity context</span>
      <span><span className="strip"><i className="x" /></span> contradicts</span>
      <span><span className="strip"><i /></span> no evidence</span>
    </div>
  );
}

/** Sequential risk scale for SRI 0–100 (light → deep red). */
const STOPS = [[0, [244, 246, 248]], [25, [242, 227, 196]], [50, [227, 178, 107]], [75, [199, 104, 63]], [100, [142, 37, 37]]];
export function heatColor(v) {
  const x = Math.max(0, Math.min(100, v || 0));
  for (let i = 1; i < STOPS.length; i++) {
    const [b, cb] = STOPS[i], [a, ca] = STOPS[i - 1];
    if (x <= b) {
      const t = (x - a) / (b - a);
      return `rgb(${ca.map((c, j) => Math.round(c + (cb[j] - c) * t)).join(",")})`;
    }
  }
  return "rgb(142,37,37)";
}
export const heatInk = (v) => (v > 58 ? "#fff" : "#18222e");

export function Sparkline({ values, width = 74, height = 22, highlight }) {
  const v = values.map((x) => (x == null ? null : x));
  const pts = v.map((y, i) => (y == null ? null : [i * (width - 4) / Math.max(1, v.length - 1) + 2, height - 2 - (y / 100) * (height - 4)]));
  const d = pts.filter(Boolean).map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  const hi = highlight != null ? pts[highlight] : pts[pts.length - 1];
  return (
    <svg width={width} height={height} aria-hidden="true">
      <path d={d} fill="none" stroke="#1f4a78" strokeWidth="1.5" />
      {hi && <circle cx={hi[0]} cy={hi[1]} r="2.6" fill="#1f4a78" />}
    </svg>
  );
}

/** Small multi-series line chart over periods (0–100). */
export function LineChart({ periods, series, height = 180, selected }) {
  const W = 560, H = height, L = 34, R = 24, T = 10, B = 26;
  const x = (i) => L + (i * (W - L - R)) / Math.max(1, periods.length - 1);
  const y = (v) => T + (1 - v / 100) * (H - T - B);
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Risk indicator over time">
      {[0, 25, 50, 75, 100].map((g) => (
        <g key={g}><line x1={L} x2={W - R} y1={y(g)} y2={y(g)} stroke="#e3e8ed" /><text x={L - 6} y={y(g) + 4} fontSize="11" textAnchor="end" fill="#8a94a3">{g}</text></g>
      ))}
      {periods.map((p, i) => <text key={p} x={x(i)} y={H - 6} fontSize="11" textAnchor="middle" fill={p === selected ? "#18222e" : "#8a94a3"} fontWeight={p === selected ? 700 : 400}>{p.slice(5)}/{p.slice(2, 4)}</text>)}
      {series.map((s) => {
        const pts = s.values.map((v, i) => (v == null ? null : [x(i), y(v)])).filter(Boolean);
        return (
          <g key={s.name}>
            <path d={pts.map((p, i) => `${i ? "L" : "M"}${p[0]},${p[1]}`).join(" ")} fill="none" stroke={s.color} strokeWidth={s.width || 2} strokeDasharray={s.dash} />
            {pts.map((p, i) => <circle key={i} cx={p[0]} cy={p[1]} r={s.width > 2 ? 3.4 : 2.4} fill={s.color} />)}
          </g>
        );
      })}
    </svg>
  );
}

export function HBar({ value, max = 1, color }) {
  return <div className="hbar"><div style={{ width: `${Math.max(0, Math.min(1, (value || 0) / max)) * 100}%`, background: color }} /></div>;
}

export function TargetLink({ type, id, children }) {
  const to = { entity: `/entities/${id}`, case: `/cases/${id}`, asset: `/assets/${id}`, analyst: `/analysts/${id}`, control: `/controls/${id}` }[type];
  return to ? <Link to={to}>{children || id}</Link> : <span>{children || id}</span>;
}

export function Loading({ what = "Loading" }) { return <div className="loading">{what}…</div>; }

export function ErrorBox({ error }) {
  if (!error) return null;
  return (
    <div className="error">
      {error.message}
      {error.status === 409 && <> <Link to="/pipeline">Open the pipeline page</Link> to run the analysis.</>}
    </div>
  );
}

export function Panel({ title, aside, children, className = "" }) {
  return (
    <section className={`panel ${className}`}>
      {(title || aside) && <header><h2>{title}</h2>{aside && <small>{aside}</small>}</header>}
      <div className="body">{children}</div>
    </section>
  );
}

export function PeriodSelect({ period, onChange }) {
  const meta = useMeta();
  if (!meta) return null;
  return (
    <label className="field noprint" style={{ minWidth: 150 }}>
      Reporting period
      <select value={period} onChange={(e) => onChange(e.target.value)}>
        {[...meta.periods].reverse().map((p) => <option key={p} value={p}>{new Date(p + "-01").toLocaleString("en-GB", { month: "long", year: "numeric" })}</option>)}
      </select>
    </label>
  );
}
