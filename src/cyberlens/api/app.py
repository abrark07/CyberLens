"""CyberLens API + web UI server (fully offline: the built React app is served from frontend/dist).

  python -m cyberlens.api            # http://127.0.0.1:8000
"""
from __future__ import annotations
import io, re, zipfile
import pandas as pd
from fastapi import FastAPI, HTTPException, Query, UploadFile, File, Form
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from ..pipeline.common import ROOT, SUBMISSIONS, WAREHOUSE, TABLES, verify_audit_log
from . import reviews, pack
from .jobs import JobRunner, STAGES, STAGE_IDS
from .store import Store, records

app = FastAPI(title="CyberLens — Supervisory Analytics Tool for SOC Assessment", version="1.0")
store = Store()
jobs = JobRunner(on_finish=lambda job: store.reload(force=True))
DIST = ROOT / "frontend" / "dist"


def need_data():
    if not store.check():
        raise HTTPException(409, "No analysis results yet. Run the pipeline from the Pipeline page first.")


def period_or_latest(period):
    need_data()
    if period is None: return store.periods[-1]
    if period not in store.periods: raise HTTPException(404, f"Unknown period {period}. Available: {', '.join(store.periods)}")
    return period


# ---------------------------------------------------------------- system
@app.get("/api/health")
def health():
    return {"status": "ok", "results_ready": store.check(), "pipeline": (jobs.status() or {}).get("state")}


@app.get("/api/meta")
def meta():
    need_data(); return store.meta()


# ---------------------------------------------------------------- supervision views
@app.get("/api/overview")
def overview(period: str | None = None):
    return store.overview(period_or_latest(period))


@app.get("/api/entities/{cse_id}")
def entity(cse_id: str, period: str | None = None):
    d = store.entity(cse_id, period_or_latest(period))
    if d is None: raise HTTPException(404, f"No submission for {cse_id} in that period.")
    dec = reviews.latest_by_finding()
    for f in d["entity_findings"] + d["samples"]: f["review"] = dec.get(f.get("finding_id"))
    return d


@app.get("/api/queues")
def queue(period: str | None = None, queue: str = "alert_sample", limit: int = Query(100, le=500)):
    p = period_or_latest(period)
    items = store.queue(p, queue, limit); dec = reviews.latest_by_finding()
    for i in items: i["review"] = dec.get(i.get("finding_id"))
    counts = store.queues[store.queues.period == p].groupby("queue").size().to_dict()
    return {"period": p, "queue": queue, "counts": {k: int(v) for k, v in counts.items()}, "items": items}


@app.get("/api/queues/export.csv")
def queue_export(period: str | None = None, queue: str = "alert_sample"):
    p = period_or_latest(period)
    df = pd.DataFrame(store.queue(p, queue, 1000))
    buf = io.StringIO(); df.to_csv(buf, index=False)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="cyberlens_{queue}_{p}.csv"'})


@app.get("/api/findings")
def findings(period: str | None = None, cse: str | None = None, level: str | None = None, status: str | None = None,
             capability: str | None = None, q: str | None = None, limit: int = Query(50, le=500), offset: int = 0):
    need_data()
    return store.findings_page(period, cse, level, status, capability, q, limit, offset)


@app.get("/api/findings/{fid}")
def finding(fid: str):
    need_data(); d = store.finding(fid)
    if d is None: raise HTTPException(404, f"Finding {fid} not found.")
    d["reviews"] = reviews.for_finding(fid)
    return d


@app.get("/api/findings/{fid}/pack", response_class=HTMLResponse)
def evidence_pack(fid: str, examiner: str = "examiner"):
    need_data(); d = store.finding(fid)
    if d is None: raise HTTPException(404, f"Finding {fid} not found.")
    page, digest = pack.generate(d, reviews.for_finding(fid), examiner[:60])
    return HTMLResponse(page, headers={"X-Pack-SHA256": digest})


class ReviewIn(BaseModel):
    decision: str
    note: str = ""
    examiner: str = "examiner"


@app.post("/api/findings/{fid}/review")
def review(fid: str, body: ReviewIn):
    need_data(); d = store.finding(fid)
    if d is None: raise HTTPException(404, f"Finding {fid} not found.")
    try:
        return reviews.add(d, body.decision, body.note, body.examiner)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/reviews")
def review_list():
    return {"reviews": reviews.all_reviews(), "calibration": reviews.calibration()}


# ---------------------------------------------------------------- assurance sampling
def _sampling_args(p, confidence):
    if not 0.001 <= p <= 0.5: raise HTTPException(422, "Tolerable rate must be between 0.1% and 50%.")
    if not 0.5 <= confidence <= 0.999: raise HTTPException(422, "Confidence must be between 50% and 99.9%.")


@app.get("/api/sampling")
def sampling(period: str | None = None, p: float = 0.05, confidence: float = 0.95):
    per = period_or_latest(period); _sampling_args(p, confidence)
    d = store.sampling(per, p, confidence)
    if d is None: raise HTTPException(404, "No sampling plan yet. Run the pipeline (Assurance sampling stage).")
    return d


@app.get("/api/sampling/{cse_id}")
def sampling_entity(cse_id: str, period: str | None = None, p: float = 0.05, confidence: float = 0.95):
    per = period_or_latest(period); _sampling_args(p, confidence)
    d = store.sampling_cases(cse_id, per, p, confidence)
    if d is None: raise HTTPException(404, f"No sampling plan for {cse_id} in {per}.")
    return d


@app.get("/api/sampling/{cse_id}/export.csv")
def sampling_export(cse_id: str, period: str | None = None, p: float = 0.05, confidence: float = 0.95):
    per = period_or_latest(period); _sampling_args(p, confidence)
    d = store.sampling_cases(cse_id, per, p, confidence)
    if d is None: raise HTTPException(404, f"No sampling plan for {cse_id} in {per}.")
    buf = io.StringIO(); pd.DataFrame(d["cases"]).to_csv(buf, index=False)
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="assurance_sample_{cse_id}_{per}.csv"'})


# ---------------------------------------------------------------- drill-down to source records
@app.get("/api/cases/{case_id}")
def case(case_id: str):
    need_data(); d = store.case(case_id)
    if d is None: raise HTTPException(404, f"Case {case_id} not found.")
    return d


@app.get("/api/assets/{asset_id}")
def asset(asset_id: str):
    need_data(); d = store.asset(asset_id)
    if d is None: raise HTTPException(404, f"Asset {asset_id} not found.")
    return d


@app.get("/api/analysts/{analyst_id}")
def analyst(analyst_id: str):
    need_data(); d = store.analyst(analyst_id)
    if d is None: raise HTTPException(404, f"Analyst {analyst_id} not found.")
    return d


@app.get("/api/controls/{control_id}")
def control(control_id: str):
    need_data(); d = store.control(control_id)
    if d is None: raise HTTPException(404, f"Control {control_id} not found.")
    return d


# ---------------------------------------------------------------- methodology, validation, quality, audit
@app.get("/api/signals/catalog")
def catalog():
    need_data(); return store.catalog()


@app.get("/api/validation")
def validation():
    need_data()
    if not store.validation: raise HTTPException(404, "No validation report. It is produced when ground truth is available.")
    return store.validation


@app.get("/api/data-quality")
def data_quality():
    need_data(); return store.data_quality()


@app.get("/api/audit")
def audit(limit: int = 50):
    import json
    p = WAREHOUSE / "audit_log.jsonl"
    if not p.exists(): return {"valid": True, "entries": 0, "recent": []}
    ok, n = verify_audit_log(p)
    lines = p.read_text().splitlines()
    return {"valid": ok, "entries": len(lines), "verified_entries": n, "recent": [json.loads(l) for l in lines[-limit:]][::-1]}


# ---------------------------------------------------------------- pipeline execution & data intake
class RunIn(BaseModel):
    stages: list[str] | None = None


@app.get("/api/pipeline")
def pipeline_info():
    subs = sorted({(p.parent.name, p.name) for p in SUBMISSIONS.glob("*/*") if p.is_dir()}) if SUBMISSIONS.exists() else []
    return {"stages": STAGES, "status": jobs.status(), "history": jobs.history(),
            "submissions": [{"cse_id": c, "period": p} for c, p in subs],
            "corpus_available": (ROOT / "data/interim/guide_alerts_selected.parquet").exists()}


@app.post("/api/pipeline/run")
def pipeline_run(body: RunIn):
    stages = body.stages or [s["id"] for s in STAGES if not s.get("optional")]
    try:
        return jobs.start(stages)
    except RuntimeError as e:
        raise HTTPException(409, str(e))
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/api/pipeline/status")
def pipeline_status():
    return jobs.status() or {"state": "idle"}


NAME_RE = re.compile(r"^((%s)\.(csv|csv\.gz|json|jsonl)|manifest\.json|manifest\.sig)$" % "|".join(TABLES))


@app.post("/api/submissions")
async def upload(cse_id: str = Form(...), period: str = Form(...), files: list[UploadFile] = File(...)):
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,32}", cse_id): raise HTTPException(422, "Entity ID may contain letters, digits, '-' and '_' only.")
    if not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", period): raise HTTPException(422, "Period must look like 2026-09.")
    dest = SUBMISSIONS / cse_id / period; saved, rejected = [], []
    blobs = []
    for f in files:
        data = await f.read()
        if f.filename.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                blobs += [(n.split("/")[-1], z.read(n)) for n in z.namelist() if not n.endswith("/")]
        else:
            blobs.append((f.filename.split("/")[-1].split("\\")[-1], data))
    for name, data in blobs:
        if NAME_RE.match(name):
            dest.mkdir(parents=True, exist_ok=True); (dest / name).write_bytes(data); saved.append(name)
        else:
            rejected.append(name)
    if not saved:
        raise HTTPException(422, f"No recognised table files. Name files after the tables ({', '.join(TABLES)}) with .csv, .csv.gz, .json or .jsonl.")
    signed = {"manifest.json", "manifest.sig"} <= set(saved)
    missing = [t for t in TABLES if not any(s.startswith(t + ".") for s in saved) and not any((dest / f"{t}{e}").exists() for e in (".csv", ".csv.gz", ".json", ".jsonl"))]
    return {"cse_id": cse_id, "period": period, "saved": saved, "rejected": rejected, "missing_tables": missing, "signed": signed,
            "next": "Run the pipeline to analyse the new submission."}


# ---------------------------------------------------------------- web UI (single-page app)
if (DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"): raise HTTPException(404, "Unknown API route.")
    f = DIST / path
    if path and f.is_file(): return FileResponse(f)
    if (DIST / "index.html").exists(): return FileResponse(DIST / "index.html")
    return JSONResponse({"message": "UI not built. Run `npm run build` in frontend/, or use the API at /docs."})
