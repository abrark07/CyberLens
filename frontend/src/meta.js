import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "./api.js";

let metaCache = null;
const listeners = new Set();

export function useMetaState() {
  const [m, setM] = useState(metaCache);
  useEffect(() => { listeners.add(setM); setM(metaCache); return () => listeners.delete(setM); }, []);
  return m;
}

export function refreshMeta() {
  return api("/meta")
    .then((m) => { metaCache = m; listeners.forEach((f) => f(m)); return m; })
    .catch(() => { metaCache = null; listeners.forEach((f) => f(null)); return null; });
}

/** Period lives in the URL (?period=2026-09) so every view is linkable; falls back to the latest period. */
export function usePeriod() {
  const [params, setParams] = useSearchParams();
  const meta = useMetaState();
  const period = params.get("period") || meta?.latest_period;
  const setPeriod = (p) => { const n = new URLSearchParams(params); n.set("period", p); setParams(n, { replace: true }); };
  return [period, setPeriod];
}
