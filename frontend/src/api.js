import { useCallback, useEffect, useState } from "react";

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export async function api(path, opts = {}) {
  const res = await fetch(`/api${path}`, {
    ...opts,
    headers: opts.body && !(opts.body instanceof FormData) ? { "Content-Type": "application/json", ...(opts.headers || {}) } : opts.headers,
  });
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON */ }
  if (!res.ok) throw new ApiError(res.status, (data && data.detail) || `Request failed (${res.status})`);
  return data;
}

/** Fetch on mount and whenever `deps` change. Returns {data, error, loading, reload}. */
export function useApi(path, deps = []) {
  const [state, set] = useState({ data: null, error: null, loading: true, path: null });
  const fetchIt = useCallback((keep) => {
    if (!path) return;
    // a new path clears stale data; an explicit reload keeps the current view on screen
    set((s) => ({ data: keep ? s.data : null, error: null, loading: true, path }));
    api(path).then((data) => set({ data, error: null, loading: false, path }))
      .catch((error) => set({ data: keep ? null : null, error, loading: false, path }));
  }, [path]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => fetchIt(false), [fetchIt, ...deps]);
  const fresh = state.path === path;
  return { data: fresh ? state.data : null, error: fresh ? state.error : null, loading: !fresh || state.loading, reload: () => fetchIt(true) };
}

export const pct = (v, d = 0) => (v == null ? "—" : `${(v * 100).toFixed(d)}%`);
export const num = (v, d = 0) => (v == null ? "—" : Number(v).toLocaleString("en-IN", { maximumFractionDigits: d, minimumFractionDigits: d }));
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "—");
export const minutes = (m) => {
  if (m == null) return "—";
  if (m < 1) return `${Math.round(m * 60)} s`;
  if (m < 90) return `${m.toFixed(m < 10 ? 1 : 0)} min`;
  if (m < 60 * 36) return `${(m / 60).toFixed(1)} h`;
  return `${(m / 1440).toFixed(1)} d`;
};
export const monthName = (p) => {
  if (!p) return "";
  const [y, m] = p.split("-");
  return new Date(Number(y), Number(m) - 1, 1).toLocaleString("en-GB", { month: "long", year: "numeric" });
};
export const sectorName = (s) => ({ power_energy: "Power & energy", bfsi: "Banking & finance", telecom: "Telecom", transport: "Transport",
  government: "Government", strategic_public: "Strategic & public enterprises", health: "Health" }[s] || s);
