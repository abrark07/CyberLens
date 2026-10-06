"""Shared paths, config loading and IO helpers for the CyberLens analytics pipeline."""
from __future__ import annotations
import hashlib, json, os, pathlib, time
import yaml

ROOT = pathlib.Path(os.environ.get("CYBERLENS_ROOT", pathlib.Path(__file__).resolve().parents[3]))
CONFIG = ROOT / "config"
SUBMISSIONS = pathlib.Path(os.environ.get("CYBERLENS_SUBMISSIONS", ROOT / "data/submissions"))
WAREHOUSE = pathlib.Path(os.environ.get("CYBERLENS_WAREHOUSE", ROOT / "data/warehouse"))
TABLES = ["cse_profile", "assets", "controls", "alerts", "cases", "investigation_events", "escalations", "dispositions"]
FORMATS = [".csv.gz", ".csv", ".jsonl", ".json"]     # §4 FR-2: CSV, JSON (database exports land as CSV/JSON)


def load_yaml(name: str) -> dict:
    return yaml.safe_load(open(CONFIG / name))


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_table_file(folder: pathlib.Path, table: str) -> pathlib.Path | None:
    for ext in FORMATS:
        p = folder / f"{table}{ext}"
        if p.exists():
            return p
    return None


def log_event(kind: str, **payload):
    """Append-only, hash-chained audit log (tamper-evident; FR-13 traceability & auditability)."""
    WAREHOUSE.mkdir(parents=True, exist_ok=True)
    path = WAREHOUSE / "audit_log.jsonl"
    prev = "0" * 64
    if path.exists():
        with open(path, "rb") as f:
            lines = f.read().splitlines()
            if lines:
                prev = json.loads(lines[-1])["hash"]
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "kind": kind, "payload": payload, "prev": prev}
    rec["hash"] = hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()
    with open(path, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n")
    return rec["hash"]


def verify_audit_log(path: pathlib.Path | None = None) -> tuple[bool, int]:
    path = path or WAREHOUSE / "audit_log.jsonl"
    prev, n = "0" * 64, 0
    for line in open(path):
        rec = json.loads(line); h = rec.pop("hash")
        if rec["prev"] != prev or hashlib.sha256(json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest() != h:
            return False, n
        prev, n = h, n + 1
    return True, n
