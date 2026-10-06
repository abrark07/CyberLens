"""Examiner decisions on findings (accept / refine / dismiss). Stored in SQLite and mirrored to the
hash-chained audit log. Aggregated per signal they form the expert-calibration feedback (step 7 of the design)."""
from __future__ import annotations
import os, pathlib, sqlite3, time
from ..pipeline.common import WAREHOUSE, log_event

APP_DIR = pathlib.Path(os.environ.get("CYBERLENS_APP_DIR", WAREHOUSE.parent / "app"))   # SQLite needs a filesystem with file locking
DB = APP_DIR / "reviews.db"
DECISIONS = {"accept", "refine", "dismiss"}


def _con():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT, decision TEXT, note TEXT,
                 examiner TEXT, ts TEXT, status_at_review TEXT, signal_ids TEXT, cse_id TEXT, period TEXT, capability TEXT, audit_hash TEXT)""")
    return c


def add(finding: dict, decision: str, note: str, examiner: str) -> dict:
    if decision not in DECISIONS: raise ValueError(f"decision must be one of {sorted(DECISIONS)}")
    if decision in ("refine", "dismiss") and not note.strip(): raise ValueError("Add a note explaining why the finding is refined or dismissed.")
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    h = log_event("review", finding_id=finding["finding_id"], decision=decision, examiner=examiner, note=note)
    with _con() as c:
        cur = c.execute("INSERT INTO reviews (finding_id, decision, note, examiner, ts, status_at_review, signal_ids, cse_id, period, capability, audit_hash) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?)", (finding["finding_id"], decision, note, examiner, ts, finding.get("status"),
                                                            finding.get("signal_ids"), finding.get("cse_id"), finding.get("period"), finding.get("capability"), h))
        rid = cur.lastrowid
    return {"id": rid, "finding_id": finding["finding_id"], "decision": decision, "note": note, "examiner": examiner, "ts": ts, "audit_hash": h}


def for_finding(fid: str) -> list[dict]:
    with _con() as c:
        return [dict(r) for r in c.execute("SELECT * FROM reviews WHERE finding_id = ? ORDER BY id DESC", (fid,))]


def latest_by_finding() -> dict:
    with _con() as c:
        rows = c.execute("SELECT finding_id, decision FROM reviews r WHERE id = (SELECT max(id) FROM reviews WHERE finding_id = r.finding_id)")
        return {r["finding_id"]: r["decision"] for r in rows}


def all_reviews(limit=200) -> list[dict]:
    with _con() as c:
        return [dict(r) for r in c.execute("SELECT * FROM reviews ORDER BY id DESC LIMIT ?", (limit,))]


def calibration() -> list[dict]:
    """Per-signal examiner agreement: how often findings containing the signal were accepted vs dismissed."""
    out = {}
    for r in all_reviews(100000):
        for sid in (r["signal_ids"] or "").split("|"):
            if not sid: continue
            d = out.setdefault(sid, {"signal_id": sid, "accept": 0, "refine": 0, "dismiss": 0})
            d[r["decision"]] += 1
    for d in out.values():
        n = d["accept"] + d["refine"] + d["dismiss"]
        d["reviews"] = n; d["agreement"] = round((d["accept"] + .5 * d["refine"]) / n, 3) if n else None
    return sorted(out.values(), key=lambda d: -d["reviews"])
