"""Pipeline job runner: executes stages in a child process (isolated memory, live log capture), one job at a time.
Run history is persisted to <WAREHOUSE>/../app/runs.jsonl."""
from __future__ import annotations
import json, os, pathlib, subprocess, sys, threading, time, uuid
from ..pipeline.common import ROOT, WAREHOUSE, log_event

APP_DIR = pathlib.Path(os.environ.get("CYBERLENS_APP_DIR", WAREHOUSE.parent / "app"))
STAGES = [
    {"id": "corpus", "name": "Build evaluation corpus", "optional": True,
     "help": "Regenerates the 12 pseudo-CSE submissions from the real GUIDE and ServiceNow data (demo only)."},
    {"id": "ingest", "name": "Ingest & quality gate", "help": "Reads every submission, checks it against the schema and scores data quality."},
    {"id": "lifecycle", "name": "Lifecycle reconstruction", "help": "Rebuilds Alert → Acknowledge → Investigate → Escalate → Respond → Close for every case."},
    {"id": "features", "name": "Entity features", "help": "Observed and self-reported KPIs per CSE and period."},
    {"id": "signals", "name": "Signal detection", "help": "Runs the 25 supervisory signal detectors."},
    {"id": "triangulate", "name": "Evidence triangulation", "help": "Groups signals into findings and checks them across independent evidence dimensions."},
    {"id": "prioritise", "name": "Prioritisation", "help": "Scores findings, computes the Supervisory Risk Indicator and builds review queues."},
    {"id": "sampling", "name": "Assurance sampling", "help": "Sizes and draws the random sample of unflagged cases, with a stated confidence level."},
    {"id": "robustness", "name": "Sensitivity analysis", "optional": True,
     "help": "Re-runs the analysis with every threshold scaled ±10% and ±20% to show the conclusions hold (about 10 minutes)."},
    {"id": "validate", "name": "Validation", "help": "Compares results with the evaluation ground truth (skipped when none is present)."},
]
STAGE_IDS = [s["id"] for s in STAGES]


class JobRunner:
    def __init__(self, on_finish=None):
        self.current: dict | None = None; self._lock = threading.Lock(); self.on_finish = on_finish
        APP_DIR.mkdir(parents=True, exist_ok=True)

    def history(self, n=20):
        p = APP_DIR / "runs.jsonl"
        if not p.exists(): return []
        return [json.loads(l) for l in p.read_text().splitlines()[-n:]][::-1]

    def status(self):
        return self.current or (self.history(1)[0] if self.history(1) else None)

    def start(self, stages: list[str]):
        with self._lock:
            if self.current and self.current["state"] == "running":
                raise RuntimeError("A pipeline run is already in progress.")
            bad = [s for s in stages if s not in STAGE_IDS]
            if bad or not stages: raise ValueError(f"Unknown stages: {bad or 'none given'}")
            stages = [s for s in STAGE_IDS if s in stages]          # canonical order
            job = {"run_id": uuid.uuid4().hex[:10], "state": "running", "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "finished_at": None,
                   "stages": [{"id": s, "name": next(x["name"] for x in STAGES if x["id"] == s), "state": "pending", "seconds": None} for s in stages],
                   "log": [], "error": None}
            self.current = job
        threading.Thread(target=self._run, args=(job,), daemon=True).start()
        return job

    def _cmd(self, stage):
        if stage == "corpus": return [sys.executable, "-u", str(ROOT / "src/cyberlens/build_corpus.py")]
        return [sys.executable, "-u", "-m", "cyberlens.run", "--only", stage]

    def _run(self, job):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONWARNINGS": "ignore"}
        for st in job["stages"]:
            st["state"] = "running"; t0 = time.time()
            job["log"].append(f"── {st['name']}")
            try:
                p = subprocess.Popen(self._cmd(st["id"]), cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                for line in p.stdout:
                    line = line.rstrip()
                    if line: job["log"].append(line[:400]); job["log"] = job["log"][-600:]
                rc = p.wait()
            except Exception as e:  # noqa: BLE001
                rc = -1; job["log"].append(f"{type(e).__name__}: {e}")
            st["seconds"] = round(time.time() - t0, 1)
            if rc != 0:
                st["state"] = "failed"; job["state"] = "failed"; job["error"] = f"Stage '{st['name']}' exited with code {rc}. See the log for details."
                break
            st["state"] = "done"
        else:
            job["state"] = "succeeded"
        job["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
        for st in job["stages"]:
            if st["state"] == "pending": st["state"] = "skipped"
        with open(APP_DIR / "runs.jsonl", "a") as f:
            f.write(json.dumps({k: v for k, v in job.items() if k != "log"} | {"log_tail": job["log"][-40:]}) + "\n")
        log_event("pipeline_run", run_id=job["run_id"], state=job["state"], stages=[s["id"] for s in job["stages"]])
        if self.on_finish: self.on_finish(job)
