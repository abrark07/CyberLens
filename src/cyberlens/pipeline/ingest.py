"""Pipeline step 1 — Ingest & quality gate (SIH26157 §4 FR-1..3, signal DQ01).

For every submission folder  <SUBMISSIONS>/<cse_id>/<YYYY-MM>/  it:
  1. finds each of the 8 tables in any supported format (csv, csv.gz, json, jsonl);
  2. coerces columns to the types declared in config/schema.yaml;
  3. runs table-level checks  (missing table/column, type parse failures, enum violations,
     null mandatory fields, duplicate keys, cse_id mismatch);
  4. runs cross-table checks  (orphan foreign keys, impossible time order, closed case w/o disposition);
  5. writes typed Parquet partitions to <WAREHOUSE>/<table>/<cse>_<period>.parquet, the issue list,
     a data-quality score, and a manifest row (file sha256 + record count) — and logs to the audit chain.

Re-runs are incremental: a submission is skipped when every file hash matches its manifest.
usage:  python -m cyberlens.pipeline.ingest [--cse CSE01 ...] [--budget SECONDS] [--force]
"""
from __future__ import annotations
import argparse, sys, time
import numpy as np, pandas as pd
from .common import SUBMISSIONS, WAREHOUSE, TABLES, load_yaml, sha256, find_table_file, log_event

SCHEMA = load_yaml("schema.yaml")["tables"]
WEIGHT = {"error": 1.0, "warning": 0.5, "info": 0.0}
TRUE = {"true", "1", "yes", "t", "y"}; FALSE = {"false", "0", "no", "f", "n"}
FK = [("alerts", "case_id", "cases", "case_id"), ("alerts", "asset_id", "assets", "asset_id"),
      ("alerts", "source_control_id", "controls", "control_id"), ("investigation_events", "case_id", "cases", "case_id"),
      ("escalations", "case_id", "cases", "case_id"), ("dispositions", "case_id", "cases", "case_id")]


def read_any(path) -> pd.DataFrame:
    s = str(path)
    if s.endswith((".csv", ".csv.gz")):
        return pd.read_csv(path, dtype=str, keep_default_na=True)
    if s.endswith(".jsonl"):
        return pd.read_json(path, lines=True, dtype=False).astype("object")
    return pd.read_json(path, dtype=False).astype("object")


def key_of(table: str) -> list[str]:
    return [f for f, spec in SCHEMA[table]["fields"].items() if spec.get("key")]


def coerce(df: pd.DataFrame, table: str, issues: list, ctx: dict) -> pd.DataFrame:
    fields = SCHEMA[table]["fields"]; n = len(df)
    missing = [f for f in fields if f not in df.columns]
    if missing:
        issues.append({**ctx, "table": table, "check": "missing_columns", "field": ",".join(missing), "n_bad": n, "n_total": n, "severity": "error"})
        for f in missing: df[f] = None
    extra = [c for c in df.columns if c not in fields]
    if extra:
        issues.append({**ctx, "table": table, "check": "unexpected_columns", "field": ",".join(extra), "n_bad": 0, "n_total": n, "severity": "info"})
    for f, spec in fields.items():
        raw = df[f].where(df[f].astype(str).str.strip().ne("") & df[f].notna(), None) if n else df[f]
        t = str(spec.get("type"))
        if t == "datetime" or t == "date":
            val = pd.to_datetime(raw, errors="coerce", format="ISO8601")
        elif t in ("int", "float"):
            val = pd.to_numeric(raw, errors="coerce")
        elif t == "bool":
            low = raw.astype(str).str.lower()
            val = pd.Series(np.where(low.isin(TRUE), True, np.where(low.isin(FALSE), False, None)), index=df.index, dtype="object")
        else:
            val = raw.astype("string")
        bad_parse = int((raw.notna() & pd.isna(val)).sum())
        if bad_parse:
            issues.append({**ctx, "table": table, "check": "type_parse_failure", "field": f, "n_bad": bad_parse, "n_total": n, "severity": "error"})
        if t == "enum":
            bad = int((val.notna() & ~val.isin(spec["values"])).sum())
            if bad:
                issues.append({**ctx, "table": table, "check": "enum_violation", "field": f, "n_bad": bad, "n_total": n, "severity": "error"})
        if not spec.get("nullable") and f not in missing:
            nul = int(raw.isna().sum())
            # generated-but-optional profile fields (size_band filled post-hoc) are tolerated as info
            if nul:
                issues.append({**ctx, "table": table, "check": "null_mandatory", "field": f, "n_bad": nul, "n_total": n,
                               "severity": "error" if spec.get("key") else "warning"})
        df[f] = val
    keys = key_of(table)
    if keys and n:
        dup = int(df.duplicated(keys).sum())
        if dup:
            issues.append({**ctx, "table": table, "check": "duplicate_key", "field": ",".join(keys), "n_bad": dup, "n_total": n, "severity": "error"})
    if "cse_id" in df and n:
        bad = int((df.cse_id.notna() & df.cse_id.ne(ctx["cse_id"])).sum())
        if bad:
            issues.append({**ctx, "table": table, "check": "cse_id_mismatch", "field": "cse_id", "n_bad": bad, "n_total": n, "severity": "error"})
    df["cse_id"] = ctx["cse_id"]; df["period"] = ctx["period"]
    return df[list(dict.fromkeys(list(fields) + ["cse_id", "period"]))]


def cross_checks(t: dict, issues: list, ctx: dict):
    for child, col, parent, pcol in FK:
        if child in t and parent in t and len(t[child]):
            v = t[child][col]; bad = int((v.notna() & ~v.isin(set(t[parent][pcol].dropna()))).sum())
            if bad:
                issues.append({**ctx, "table": child, "check": "orphan_fk", "field": f"{col}->{parent}", "n_bad": bad, "n_total": len(v), "severity": "error"})

    def order(name, frame, later, earlier, tol="1min"):
        if len(frame):
            bad = int((frame[later] < frame[earlier] - pd.Timedelta(tol)).sum())
            if bad:
                issues.append({**ctx, "table": name, "check": "time_order", "field": f"{later}<{earlier}", "n_bad": bad, "n_total": len(frame), "severity": "warning"})
    c = t["cases"][["case_id", "opened_at", "status"]]
    order("alerts", t["alerts"], "acknowledged_at", "created_at")
    order("dispositions", t["dispositions"].merge(c, on="case_id"), "closed_at", "opened_at")
    order("escalations", t["escalations"].merge(c, on="case_id"), "escalated_at", "opened_at")
    order("investigation_events", t["investigation_events"][["case_id", "ts"]].merge(c, on="case_id"), "ts", "opened_at")
    closed = c[c.status.eq("closed")]
    bad = int((~closed.case_id.isin(set(t["dispositions"].case_id))).sum())
    if bad:
        issues.append({**ctx, "table": "cases", "check": "closed_without_disposition", "field": "case_id", "n_bad": bad, "n_total": len(closed), "severity": "warning"})


def dq_score(issues: pd.DataFrame) -> float:
    if issues.empty:
        return 1.0
    w = issues.severity.map(WEIGHT) * (issues.n_bad / issues.n_total.clip(lower=1))
    return float(max(0.0, 1.0 - min(1.0, w.sum())))


def provenance(folder) -> dict:
    """Integrity of the submission as received: entity-signed manifest (see cyberlens.exporter). Unsigned submissions are accepted."""
    try:
        from ..exporter import verify_folder
    except ImportError:
        return {"status": "unsigned", "detail": "Signature checking unavailable (cryptography package missing).", "key_id": None}
    return verify_folder(folder)


def ingest_submission(folder, cse: str, period: str, force=False) -> dict | None:
    ctx = {"cse_id": cse, "period": period}
    files = {tb: find_table_file(folder, tb) for tb in TABLES}
    hashes = {tb: (sha256(p) if p else None) for tb, p in files.items()}
    prov = provenance(folder)
    man_path = WAREHOUSE / "manifest" / f"{cse}_{period}.parquet"
    prov_path = WAREHOUSE / "provenance" / f"{cse}_{period}.parquet"
    if man_path.exists() and not force:
        old = pd.read_parquet(man_path)
        same_prov = prov_path.exists() and pd.read_parquet(prov_path).status.iloc[0] == prov["status"]
        if dict(zip(old.table, old.sha256)) == hashes and same_prov:
            return None
    issues, typed, manifest = [], {}, []
    for tb, p in files.items():
        if p is None:
            issues.append({**ctx, "table": tb, "check": "missing_table", "field": "", "n_bad": 1, "n_total": 1, "severity": "error"})
            typed[tb] = coerce(pd.DataFrame({f: [] for f in SCHEMA[tb]["fields"]}), tb, [], ctx)
            continue
        df = read_any(p)
        typed[tb] = coerce(df, tb, issues, ctx)
        manifest.append({"submission_id": f"{cse}-{period}", "cse_id": cse, "period": period, "table": tb, "file_name": p.name,
                         "record_count": len(df), "sha256": hashes[tb], "ingested_at": pd.Timestamp.now()})
    cross_checks(typed, issues, ctx)
    if prov["status"] in ("hash_mismatch", "signature_invalid"):       # tampering or corruption lowers confidence in this submission
        issues.append({**ctx, "table": "submission", "check": f"provenance_{prov['status']}", "field": prov["detail"][:120], "n_bad": 1, "n_total": 1, "severity": "warning"})
    iss = pd.DataFrame(issues, columns=["cse_id", "period", "table", "check", "field", "n_bad", "n_total", "severity"])
    iss["rate"] = iss.n_bad / iss.n_total.clip(lower=1)
    score = dq_score(iss)
    for tb, df in typed.items():
        (WAREHOUSE / tb).mkdir(parents=True, exist_ok=True)
        df.to_parquet(WAREHOUSE / tb / f"{cse}_{period}.parquet", index=False)
    for sub, df in [("dq_issues", iss), ("dq_score", pd.DataFrame([{**ctx, "dq_score": score, "n_issues": len(iss),
                     "n_errors": int((iss.severity == "error").sum())}]))]:
        (WAREHOUSE / sub).mkdir(parents=True, exist_ok=True); df.to_parquet(WAREHOUSE / sub / f"{cse}_{period}.parquet", index=False)
    man = pd.DataFrame(manifest); man_path.parent.mkdir(parents=True, exist_ok=True)
    # manifest also records missing tables so the hash comparison sees them
    for tb in TABLES:
        if tb not in set(man.get("table", [])):
            man = pd.concat([man, pd.DataFrame([{"submission_id": f"{cse}-{period}", "cse_id": cse, "period": period, "table": tb, "sha256": None}])])
    man.to_parquet(man_path, index=False)
    prov_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame([{**ctx, **prov}]).to_parquet(prov_path, index=False)
    log_event("ingest", cse_id=cse, period=period, dq_score=round(score, 4), provenance=prov["status"], files={k: v for k, v in hashes.items()})
    return {"cse_id": cse, "period": period, "dq_score": score, "issues": len(iss)}


def discover(root=None, only=None):
    root = root or SUBMISSIONS
    for cse_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if only and cse_dir.name not in only: continue
        for per in sorted(p for p in cse_dir.iterdir() if p.is_dir()):
            yield cse_dir.name, per.name, per


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--cse", nargs="*"); ap.add_argument("--budget", type=float, default=1e9)
    ap.add_argument("--force", action="store_true"); a = ap.parse_args(argv)
    t0, done, skipped = time.time(), 0, 0
    for cse, period, folder in discover(only=a.cse):
        if time.time() - t0 > a.budget:
            print("budget exhausted — re-run to continue"); break
        r = ingest_submission(folder, cse, period, a.force)
        if r: done += 1; print(f"{cse} {period} dq={r['dq_score']:.3f} issues={r['issues']}", flush=True)
        else: skipped += 1
    print(f"ingested={done} unchanged={skipped}")


if __name__ == "__main__":
    main(sys.argv[1:])
