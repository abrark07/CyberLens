"""Fit per-incident lifecycle facts from the real ServiceNow event log (UCI 498)."""
import pandas as pd, numpy as np, pathlib
root = pathlib.Path(__file__).resolve().parents[2]
df = pd.read_csv(root/"data/raw/servicenow/incident_event_log.csv", na_values="?", low_memory=False)
for c in ["opened_at","sys_updated_at","resolved_at","closed_at"]:
    df[c] = pd.to_datetime(df[c], format="%d/%m/%Y %H:%M", errors="coerce")
df = df.sort_values(["number","sys_updated_at"])
last = df.groupby("number").tail(1).set_index("number")
states = df.groupby("number")["incident_state"].apply(lambda s: "|".join(s[s.ne(s.shift())]))
gaps = df.groupby("number")["sys_updated_at"].apply(lambda s: s.diff().dt.total_seconds().div(60).dropna().median())
inc = pd.DataFrame({
    "priority": last["priority"].str[0].map({"1":"P1","2":"P2","3":"P3","4":"P4"}),
    "ttr_min": (last["resolved_at"]-last["opened_at"]).dt.total_seconds()/60,
    "ttc_min": (last["closed_at"]-last["opened_at"]).dt.total_seconds()/60,
    "reassignment_count": last["reassignment_count"], "reopen_count": last["reopen_count"],
    "sys_mod_count": last["sys_mod_count"], "made_sla": last["made_sla"], "knowledge": last["knowledge"],
    "n_events": df.groupby("number").size(), "median_gap_min": gaps, "state_path": states,
    "closed_code": last["closed_code"]})
inc = inc[(inc.ttr_min >= 0) | inc.ttr_min.isna()]
inc.to_parquet(root/"data/interim/servicenow_lifecycle.parquet")
print("incidents", len(inc)); print(inc.priority.value_counts().to_string())
q = inc.groupby("priority")[["ttr_min","reassignment_count","reopen_count","n_events"]].quantile([.05,.5,.95]).unstack().round(1)
print(q.to_string())
print("made_sla by priority\n", inc.groupby("priority").made_sla.mean().round(3).to_string())
print("share reassigned>0", (inc.reassignment_count>0).mean().round(3), "reopened>0", (inc.reopen_count>0).mean().round(3))
print("top state paths\n", inc.state_path.value_counts().head(6).to_string())
