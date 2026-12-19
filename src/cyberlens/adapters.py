"""Adapters: turn exports from a real SOC tool into CyberLens tables, then hand over to the exporter (minimise, sign).

  python -m cyberlens.adapters list
  python -m cyberlens.adapters convert --profile splunk_es_notable --src export/ --cse CSE01 --period 2026-10 --out raw_export/
  python -m cyberlens.exporter pack --src raw_export/ --cse CSE01 --period 2026-10 --key keys/CSE01.private.pem --out submissions/CSE01/2026-10

A profile (config/adapters/<name>.yaml) maps source columns to the schema in config/schema.yaml: renames, value maps,
constants, grouping (e.g. one case per incident id) and datetime normalisation to ISO 8601. After conversion a coverage
report lists what the export could not supply, so the entity knows which analyses will be weaker (they surface as lower
data-quality scores in CyberLens, never as invented values). Nothing is guessed: a field that cannot be mapped stays empty.
"""
from __future__ import annotations
import argparse, json, pathlib, sys
import pandas as pd, yaml
from .pipeline.common import CONFIG, load_yaml

SCHEMA = load_yaml("schema.yaml")["tables"]
PROFILES = CONFIG / "adapters"
DATETIME_FIELDS = lambda t: [f for f, d in SCHEMA[t]["fields"].items() if d["type"] in ("datetime", "date")]


def profiles() -> dict:
    return {p.stem: yaml.safe_load(p.read_text()) for p in sorted(PROFILES.glob("*.yaml"))}


def _read(path: pathlib.Path) -> pd.DataFrame:
    if path.suffix == ".json": return pd.read_json(path, dtype=False).astype("object")
    return pd.read_csv(path, dtype=str)


def _iso(s: pd.Series) -> pd.Series:
    t = pd.to_datetime(s, errors="coerce", utc=True, format="mixed")
    return t.dt.strftime("%Y-%m-%dT%H:%M:%S").where(t.notna(), None)


def convert_table(name: str, spec: dict, src_dir: pathlib.Path, cse: str, period: str | None):
    df = _read(src_dir / spec["source"])
    if spec.get("only_if_not_null"):
        col = spec["only_if_not_null"]
        df = df[df[col].notna() & df[col].astype(str).str.strip().ne("")]
    if spec.get("group_by"): df = df.drop_duplicates(spec["group_by"], keep="first")
    out = pd.DataFrame(index=df.index); missing_src = []
    for target, source in spec["columns"].items():
        if source in df.columns: out[target] = df[source]
        else: missing_src.append(source); out[target] = None
    for target, mp in spec.get("values", {}).items():
        if target in out: out[target] = out[target].map(lambda v: mp.get(str(v).strip(), mp.get(str(v).strip().lower(), v)) if pd.notna(v) else v)
    for target, v in spec.get("constants", {}).items(): out[target] = v
    if spec.get("id_suffix"):
        key = "escalation_id" if "escalation_id" in out else None
        if key: out[key] = out[key].astype(str) + spec["id_suffix"]
    out["cse_id"] = cse if "cse_id" in SCHEMA[name]["fields"] else None
    if "cse_id" not in SCHEMA[name]["fields"]: out = out.drop(columns="cse_id")
    for f in DATETIME_FIELDS(name):
        if f in out: out[f] = _iso(out[f])
    if period and name in ("alerts", "cases"):
        col = "created_at" if name == "alerts" else "opened_at"
        out = out[out[col].fillna("").str.startswith(period)]
    return out.reset_index(drop=True), missing_src


def coverage(name: str, df: pd.DataFrame) -> dict:
    """Schema fields the export did not provide (all empty), and which of them are mandatory."""
    fields = SCHEMA[name]["fields"]
    empty = [f for f in fields if f != "cse_id" and (f not in df or df[f].isna().all())]
    mandatory = [f for f in empty if not fields[f].get("nullable", False)]
    return {"rows": int(len(df)), "not_supplied": empty, "mandatory_not_supplied": mandatory}


def convert(profile: str, src, cse: str, period: str | None, out) -> dict:
    P = profiles().get(profile)
    if P is None: raise SystemExit(f"unknown profile '{profile}'; available: {', '.join(profiles())}")
    src, out = pathlib.Path(src), pathlib.Path(out); out.mkdir(parents=True, exist_ok=True)
    report = {"profile": profile, "cse_id": cse, "period": period, "tables": {}, "missing_source_columns": {}, "not_covered_by_profile": []}
    for name, spec in P["tables"].items():
        df, miss = convert_table(name, spec, src, cse, period)
        df.to_csv(out / f"{name}.csv", index=False)
        report["tables"][name] = coverage(name, df)
        if miss: report["missing_source_columns"][name] = miss
    report["not_covered_by_profile"] = [t for t in SCHEMA if t not in P["tables"] and t != "submission_manifest"]
    (out / "adapter_report.json").write_text(json.dumps(report, indent=1))
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    c = sub.add_parser("convert")
    c.add_argument("--profile", required=True); c.add_argument("--src", required=True); c.add_argument("--cse", required=True)
    c.add_argument("--period"); c.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for k, v in profiles().items(): print(f"{k:24s} {v['description']}")
        return
    r = convert(a.profile, a.src, a.cse, a.period, a.out)
    for t, c_ in r["tables"].items():
        print(f"{t:16s} {c_['rows']:>7} rows; not supplied: {', '.join(c_['not_supplied']) or 'nothing'}")
    if r["not_covered_by_profile"]:
        print("tables this profile cannot supply (take them from another source):", ", ".join(r["not_covered_by_profile"]))


if __name__ == "__main__":
    main(sys.argv[1:])
