"""Stage 2: collapse GUIDE evidence rows -> one row per alert for the selected pseudo-CSE orgs."""
import duckdb, yaml, pathlib
root = pathlib.Path(__file__).resolve().parents[2]
roster = yaml.safe_load(open(root/"config/corpus.yaml"))["pseudo_cse"]["roster"]
orgs = ",".join(f"'{r['guide_org']}'" for r in roster)
con = duckdb.connect(); con.execute("SET memory_limit='1500MB'; SET threads=2; SET preserve_insertion_order=false")
con.execute(f"CREATE VIEW g AS SELECT * FROM '{root}/data/interim/guide_train/*.parquet' WHERE OrgId IN ({orgs})")
con.execute(f"""COPY (
  SELECT OrgId org, IncidentId incident, AlertId alert, min(Timestamp)::TIMESTAMP ts,
    any_value(DetectorId) detector, any_value(AlertTitle) title, any_value(Category) category,
    string_agg(DISTINCT MitreTechniques, ';') FILTER (WHERE MitreTechniques IS NOT NULL) mitre,
    mode(IncidentGrade) grade,
    string_agg(DISTINCT ActionGranular, ';') FILTER (WHERE ActionGranular IS NOT NULL) actions,
    min(DeviceId) FILTER (WHERE DeviceId <> '98799') device,
    mode(OSFamily) FILTER (WHERE DeviceId <> '98799') os_family,
    max(SuspicionLevel) suspicion, max(LastVerdict) verdict,
    string_agg(DISTINCT EntityType, ';') entity_types, count(*) evidence_rows
  FROM g GROUP BY 1,2,3) TO '{root}/data/interim/guide_alerts_selected.parquet' (FORMAT parquet)""")
print(con.execute(f"""SELECT org, count(*) alerts, count(DISTINCT incident) incidents, count(DISTINCT device) devices,
   count(*) FILTER (WHERE device IS NULL) no_device, count(*) FILTER (WHERE mitre IS NOT NULL) w_mitre
   FROM '{root}/data/interim/guide_alerts_selected.parquet' GROUP BY 1 ORDER BY 1""").df().to_string(index=False))
