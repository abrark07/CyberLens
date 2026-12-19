# CyberLens — Evidence-Driven Supervisory Analytics (SIH26157 · SAT-SA)

[![pipeline-and-tests](https://github.com/abrark07/CyberLens/actions/workflows/ci.yml/badge.svg)](https://github.com/abrark07/CyberLens/actions/workflows/ci.yml)

Team Kernel Crew · Smart India Hackathon 2026 · NTRO / NCIIPC

CyberLens helps NCIIPC supervisors analyse periodic SOC alert and case-management submissions
from many Critical Sector Entities (CSEs), find **execution gaps** and **negative space**, and
prioritise entities, controls, processes and alert samples for expert manual review.
It runs fully offline. It is a supervisory analytics capability, not a SOC/SIEM.

## Quick start

**Windows:** double-click `start.bat`. **Linux/macOS:** `bash start.sh`. **Docker:** `docker compose up --build`.
Then open <http://127.0.0.1:8000>.

The repository ships with the complete demo corpus (72 signed monthly submissions from 12 entities, about 150 MB in
`data/submissions/`) and the pre-built web UI (`frontend/dist/`), so a fresh clone runs with no downloads and no Node.js.
The script installs the Python dependencies, analyses the submissions on first run (about 2–6 minutes, depending on
the machine) and starts the server.
Figures in this README and in `docs/VALIDATION.md` were produced with Python 3.13, pandas 2.3.3, numpy 2.5,
scikit-learn 1.9, duckdb 2.0. Other library versions give the same conclusions with small differences in the last
digit (for example entity AUC 0.86 against 0.85 on another set of versions).

For an air-gapped machine, run `pip download -r requirements.txt -d wheels` on a connected machine and copy the
`wheels/` folder across; the start scripts install from it automatically.

Manual equivalent:

```bash
pip install -r requirements.txt
export PYTHONPATH=src            # Windows: set PYTHONPATH=src
python -m cyberlens.run          # full analysis pipeline
python -m cyberlens.api          # API + web UI on http://127.0.0.1:8000  (API docs at /docs)
python -m pytest -q              # 85 tests: pipeline steps, advancements, validation tools and API (run the pipeline first)
```

## Submission documents

| Deliverable | File |
|---|---|
| 2-page architecture | [`docs/CyberLens_Architecture.pdf`](docs/CyberLens_Architecture.pdf) |
| 5-slide technical presentation | [`docs/CyberLens_Slides.pdf`](docs/CyberLens_Slides.pdf) |
| 2-minute demo video | [`docs/CyberLens_demo.mp4`](docs/CyberLens_demo.mp4) (voice-over script: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md)) |
| Validation report | [`docs/VALIDATION.md`](docs/VALIDATION.md), blind trials: [`docs/BLIND_TRIAL.md`](docs/BLIND_TRIAL.md) |

The PDFs are rendered from `docs/src/*.html` by `python docs/src/render.py`, which fills in the blind-trial figures from
`docs/blind_trial.json`, so the documents cannot drift from the results.

## Screenshots

| | |
|---|---|
| ![Overview](docs/screenshots/01_overview.png) | ![Finding](docs/screenshots/18_finding_what_would_change.png) |
| Overview: risk heatmap and ranking | A finding: evidence, and what would change it |
| ![Assurance sampling](docs/screenshots/16_assurance_sampling.png) | ![Validation](docs/screenshots/21_validation_new_panels.png) |
| Assurance sampling of unflagged cases | Validation, ablation and sensitivity |

## Architecture

```
 CSE submissions (CSV / CSV.gz / JSON / JSONL, uploaded in the UI or dropped in data/submissions/<CSE>/<YYYY-MM>/)
        │
        ▼  Pipeline (python -m cyberlens.run, or "Run analysis" in the UI — runs as a background job)
 1 Ingest & quality gate ─► 2 Lifecycle reconstruction ─► 3 Signal detection (25) ─► 4 Evidence triangulation
                                                                                         │
 7 Examiner decisions ◄── 6 Validation ◄── 5 Prioritisation: score, Supervisory Risk Indicator, review queues
        │                                      │
        ▼                                      ▼
 data/app/reviews.db           data/warehouse/*.parquet  ──►  FastAPI (src/cyberlens/api)  ──►  React UI (frontend/)
 + hash-chained audit log      (DuckDB for drill-down)        JSON API + serves the built UI
```

## Web UI

| Page | What the supervisor does there |
|---|---|
| Overview | Sees which entities need attention first: CSE × capability risk heatmap, ranking with six-month trend |
| Review queues | Works through prioritised items at four levels (case samples, capabilities & practice, controls & coverage, samples per entity) plus a separate "needs judgement" queue; exports CSV |
| Entity | Risk indicator per capability, trend, self-reported vs observed KPIs, operational evidence vs peers, findings, case samples; printable report |
| Finding | Examiner's summary, 7-dimension evidence strip, evidence table with basis, **what would change this finding**, signals, score factors, history across periods; **accept / refine / dismiss**; one-click **evidence pack** |
| Case / asset / analyst / control | Drill-down to source records: reconstructed lifecycle timeline, workflow events, alerts, escalations |
| Examiner decisions | Decision log and per-signal agreement (calibration feedback) |
| Validation | Results against the evaluation ground truth and current-practice baselines |
| Method & signals | The 25 signals, problem-statement references, evidence dimensions and status rules |
| Assurance sampling | A statistically sized random sample of the cases CyberLens did *not* flag, per entity, with the confidence it gives; CSV export |
| Pipeline & data | Upload a submission, run the analysis with live progress and logs, data-quality grid, audit-chain verification |

## API (selection — full OpenAPI docs at `/docs`)

| Method & path | Purpose |
|---|---|
| `GET /api/overview?period=` | tiles, ranking with trends, CSE × capability heatmap |
| `GET /api/entities/{cse}?period=` | entity profile, capability SRI, trend, reported vs observed KPIs, findings, samples |
| `GET /api/queues?period=&queue=` · `GET /api/queues/export.csv` | review queues |
| `GET /api/findings?period=&cse=&level=&status=&capability=&q=` · `GET /api/findings/{id}` | findings list / detail with signals and score factors |
| `POST /api/findings/{id}/review` | record an examiner decision (written to SQLite and the audit chain) |
| `GET /api/cases/{id}` · `/assets/{id}` · `/analysts/{id}` · `/controls/{id}` | drill-down to source records |
| `GET /api/findings/{id}/pack` | printable, self-contained evidence pack with content hash (generation is audit-logged) |
| `GET /api/sampling?period=&p=&confidence=` · `/api/sampling/{cse}` · `/api/sampling/{cse}/export.csv` | assurance sample sizes and the sampled cases |
| `POST /api/submissions` | upload a submission (files or a ZIP; signed manifests are verified on ingest) |
| `POST /api/pipeline/run` · `GET /api/pipeline/status` · `GET /api/pipeline` | run the pipeline, poll progress, history |
| `GET /api/data-quality` · `GET /api/audit` · `GET /api/validation` · `GET /api/signals/catalog` | assurance views |

## Two-minute demo script

1. **Overview** — "Who needs supervisory attention": CSE05, CSE03, CSE07 lead. Point at the heatmap markers (corroborated findings).
2. Open **CSE03** — 595 closures in the last tenth before the SLA deadline against 28 just after (21 times the peer rate), and a reported 56-minute MTTR against 139 in its own records.
3. Open the Governance **finding** — four independent kinds of evidence (lifecycle, declared, peer, temporal), and why the score is what it is.
4. Drill into a **case** — the lifecycle timeline shows *Response: expected, missing* on a critical case closed in under three minutes; source alert and workflow underneath. **Accept** the finding.
5. Open **CSE11** — reports a 2.1 h median close time and 88% SLA compliance; its own records show 5.3 h and 68%: "good on paper".
6. **Review queues → Needs judgement** — CSE04's fast closures are automation with full workflow: *contradictory*, routed to a human, not scored as risk.
7. On the same finding, show **What would change this finding**: which evidence carries it, and the record that would clear it. Open the **Evidence pack**.
8. **Assurance sampling** — "How do we know what CyberLens missed?" A 58-case random sample of unflagged cases proves, at 95% confidence, that under 5% are affected.
9. **Validation** — 97.7% of sampled cases are real weaknesses vs 1.7% for random sampling; the same signals without triangulation reach ~30%; thresholds moved ±20% keep the entity ranking highly correlated (≥0.94) and AUC within 0.85–0.86; the self-reported KPI dashboard ranks entities worse than chance (AUC 0.28).
10. **Pipeline & data** — the grid shows which submissions are entity-signed (✓); upload a submission and press *Run analysis*; audit chain verified.

## Repository layout

```
CyberLens/
├── README.md  requirements.txt  pytest.ini  Dockerfile  docker-compose.yml  start.bat  start.sh
├── src/cyberlens/
│   ├── run.py              pipeline runner (stages, resumable)
│   ├── pipeline/           ingest, lifecycle, signals, triangulate, prioritise, sampling, robustness, validate, common
│   ├── api/                FastAPI app, read model (store), job runner (jobs), examiner reviews, explain (what would clear a
│   │                       finding), pack (evidence pack)
│   ├── exporter.py         entity-side tool: minimise, pseudonymise, sign and verify submissions
│   └── build_corpus.py     evaluation-corpus generator (real GUIDE + ServiceNow -> pseudo-CSE submissions, ground truth, signatures)
├── frontend/               React + Vite web UI: src/ and a pre-built dist/ (fonts bundled, no CDN)
├── config/
│   ├── schema.yaml         CSE submission schema: 9 tables, field-level provenance
│   ├── signals.yaml        25 signals, capabilities, triangulation, scoring, validation
│   ├── corpus.yaml         how the evaluation corpus is built, and which weaknesses are injected
│   └── trust/              public keys of the demo entities that sign the committed submissions
├── scripts/
│   ├── dataprep/           one-off steps that turn the raw GUIDE / ServiceNow downloads into data/interim
│   ├── validation/         blind_trial.py (random plans + null corpus), blind_review.py (blind examiner review kit)
│   └── demo_video/         films docs/CyberLens_demo.mp4 from the running app
├── tests/                  one module per pipeline step, plus signed-submission, sampling, API and validation-tool tests
├── .github/workflows/      CI: runs the full pipeline on the committed corpus, then the tests
├── docs/
│   ├── CyberLens_Architecture.pdf, CyberLens_Slides.pdf, CyberLens_demo.mp4, DEMO_SCRIPT.md   submission documents
│   ├── VALIDATION.md, BLIND_TRIAL.md, robustness.json, blind_trial.json                     validation results
│   ├── src/                HTML sources of the PDFs and render.py
│   └── screenshots/        UI screenshots
└── data/                   see data/README.md  (submissions/, reference/ and ground_truth/ are committed)
```

## Run the analytics pipeline

```bash
export PYTHONPATH=src
python -m cyberlens.run                  # ingest -> lifecycle -> features -> signals -> triangulate -> prioritise -> sampling -> validate
python -m cyberlens.run --only robustness   # optional, ~10 min: re-run the analysis at thresholds x0.8 .. x1.2
python -m pytest -q                      # unit + integration against the evaluation corpus, plus API
python -m cyberlens.run --only ingest --budget 150    # time-boxed incremental ingest on small machines
```

| Step | Module | Output (`data/warehouse/`) | What it does |
|---|---|---|---|
| 1 Ingest & quality gate | `pipeline/ingest.py` | `<table>/*.parquet`, `dq_issues`, `dq_score`, `manifest`, `audit_log.jsonl` | CSV/CSV.gz/JSON/JSONL; schema typing; missing/enum/key/FK/time-order checks; sha256 manifest; incremental re-ingest |
| 2 Lifecycle reconstruction | `pipeline/lifecycle.py` | `lifecycle/` | one row per case: Alert→Ack→Investigate→Escalate→Respond→Close, expected-but-missing stages, ordering, SLA |
| 3 Signal detection | `pipeline/signals.py` | `features.parquet`, `signals.parquet` | 25 detectors (12 execution gap, 7 negative space, 4 anomaly incl. Isolation Forest, peer, data quality) with rationale + evidence |
| 4 Evidence triangulation | `pipeline/triangulate.py` | `findings.parquet`, `rollups.parquet`, `entity_evidence.parquet` | signals → findings across independent dimensions; basis de-duplication; corroborated / partial / ambiguous / contradictory |
| 5 Prioritisation | `pipeline/prioritise.py` | `scored_findings`, `sri_capability`, `sri_overall`, `review_queues` | explainable score factors; 8-capability Supervisory Risk Indicator; queues for entities, controls, processes, alert samples + examiner-judgement route |
| 5b Assurance sampling | `pipeline/sampling.py` | `sampling_plan`, `sampling_draw` | splits cases into flagged / needs-judgement / unflagged; exact hypergeometric sample size for the unflagged stratum; seeded, reproducible draw |
| 5c Sensitivity (optional) | `pipeline/robustness.py` | `validation/robustness.json` | scales every detector threshold ±10% / ±20%, re-runs signals → prioritisation in an isolated warehouse, compares rankings and detection |
| 6 Validation | `pipeline/validate.py` | `validation/`, `docs/VALIDATION.md` | precision/recall@k vs random sampling & audit heuristic; SRI vs KPI dashboards; per-weakness detection; ablation of triangulation; examiner effort; sampling and sensitivity checks |

Every stage appends to a hash-chained audit log (`common.verify_audit_log()` detects tampering).

### Headline validation results (evaluation corpus)

| | CyberLens | Current practice / conventional reporting |
|---|---|---|
| Alert-sample precision @50 per period | **97.7%** | random sampling 1.7% · SLA-breach audit sampling 0% · same signals without triangulation 30.3% |
| Entity ranking AUC (weak vs clean entity-periods) | **0.86** | observed-KPI dashboard 0.55 · self-reported-KPI dashboard 0.28 |
| Injected weakness types detected by a signal | **11 / 11** | — |
| Legitimate automation decoy | **100% routed to examiner as contradictory** | — |
| Review load | ~120 items + ~25 for examiner judgement per period, from ~84k cases | — |

### Beyond the planted answer key

Planting weaknesses and then detecting them is circular, so two further checks are included
(`scripts/validation/blind_trial.py`, full results in [`docs/BLIND_TRIAL.md`](docs/BLIND_TRIAL.md)):

- **Blind trials.** Six random plans put each of the 11 weakness types in an entity it was never developed against, at a
  random strength, with detector thresholds frozen. **62 of 66** planted weaknesses reached a review queue: every one of
  the 53 not drawn from the weakest third of the strength range, and 9 of the 13 that were. Entity-ranking AUC was
  0.76–0.98 (median 0.91), against 0.47 for the self-reported KPI dashboard. The detection limits are real and shown:
  small KPI misstatements (3 of 6 found) and weak escalation suppression are the ones that slip through.
- **Null corpus.** The same real data with nothing planted gives 20 corroborated entity-level findings in 72
  entity-months, which group into 6 episodes in 3 of the 12 entities (3 standing since the first month). Each
  pseudo-entity is a real organisation's telemetry, so these are persistent differences between real organisations: a
  structural trait or a weakness, for an examiner to say. They bound the false-alarm load; they are not proven errors.
- **Blind examiner review.** `scripts/validation/blind_review.py export` produces a shuffled pack of flagged,
  needs-judgement and unflagged cases with CyberLens's verdicts removed; `score` reports agreement and Cohen's kappa once
  examiners have marked them. This is the check that removes the remaining circularity, and it needs people.

### What sets this prototype apart

| Idea | What it does | Where |
|---|---|---|
| Anomaly ≠ Finding, with a decoy | Statistical detectors never raise a finding alone; a planted legitimate-automation pattern is routed to an examiner as *contradictory*, not reported | `triangulate.py`, Validation page |
| Ablation | The same signals ranked without triangulation reach ~30% precision@50 against 97.7% with it | `validate.py` §6 |
| Examiner effort | Cases to review to find 80% of the weaknesses: about 1.5% of the population, against 80% by random sampling | `validate.py` §7 |
| Blind-spot sampling | A random sample of unflagged cases, sized to a stated confidence, bounds what CyberLens missed; checked against the injected truth | `sampling.py`, Assurance sampling page |
| Sensitivity | Every threshold moved ±20% with all stages recomputed: entity rank correlation ≥0.94, AUC 0.85–0.86, decoy still never reported | `robustness.py` |
| What would clear it | For every finding, the evidence that carries it (leave-one-dimension-out status and score) and the record that would contradict it; rule-based, no generated text | `api/explain.py` |
| Evidence pack | One printable page per finding with hashes of the source files, signature status and the audit-chain position; generation is itself audit-logged | `api/pack.py` |
| Signed, minimised submissions | Entity-side tool strips unlisted columns, pseudonymises analysts with an entity-held salt, fingerprints free text (repetition stays measurable) and signs a manifest (Ed25519). Edits after signing lower the submission's data-quality score and are shown in the UI | `exporter.py`, `ingest.py` |

Entity-side usage:

```bash
python -m cyberlens.exporter keygen --out keys/CSE01            # once: private key, public key, secret salt
python -m cyberlens.exporter pack --src raw_export/ --cse CSE01 --period 2026-10 \
        --key keys/CSE01.private.pem --salt-file keys/CSE01.salt --hash-notes --out submissions/CSE01/2026-10
python -m cyberlens.exporter verify --dir submissions/CSE01/2026-10 --pubkey keys/CSE01.pub.pem
# regulator side: copy keys/CSE01.pub.pem to config/trust/ — ingest then reports "verified" or the reason it is not
```

## Build the evaluation corpus

```bash
pip install -r requirements.txt
# 1. put GUIDE_Train.csv in data/raw/guide/ and incident_event_log.csv in data/raw/servicenow/
# 2. GUIDE CSV -> minimised parquet (sensitive columns dropped). On low-RAM machines split first:
mkdir -p /tmp/chunks && tail -n +2 data/raw/guide/GUIDE_Train.csv | split -C 250M -d -a 2 - /tmp/chunks/part_
python scripts/dataprep/ingest_guide.py /tmp/chunks 9999
python scripts/dataprep/profile_servicenow.py      # lifecycle distributions from real ServiceNow log
python scripts/dataprep/extract_selected.py        # one row per alert for the 12 roster orgs
python src/cyberlens/build_corpus.py            # submissions + ground truth + signatures (deterministic)
# small machine that kills long jobs? build in pieces, then finish:
#   python src/cyberlens/build_corpus.py CSE01 --partial     (repeat per entity; --periods=2026-07,2026-08 resumes)
#   python src/cyberlens/build_corpus.py --finalize
```

### Corpus data card (v0.1)

| | |
|---|---|
| Entities | 12 pseudo-CSEs (power & energy, BFSI, telecom, transport — 3 each), size bands S/M/L |
| Periods | 6 monthly submissions, 2026-04 … 2026-09 |
| Volume | 849k alerts, 504k cases, 4.2M investigation events, 82k escalations — 147 MB gzipped CSV |
| Real content | every alert's detector, title, category, ATT&CK techniques, analyst grade (TP/BP/FP), device, incident grouping, time-of-day — from GUIDE; case resolution-time shape, reassignment and reopen counts — from ServiceNow |
| Derived | severity (rule in `signals.yaml`), priority, SLA targets, period re-basing of timestamps |
| Generated | sector labels, asset criticality / CII flag / OT relabelling (12% of devices at OT CSEs), declared controls, self-reported KPIs, analyst IDs, investigation actions & notes, escalation records, most remediation actions (GUIDE labels only ~300) |
| Injected (validation) | 11 weakness types + 1 decoy across 11 CSEs — answer key in `data/ground_truth/injections.csv`, never read by analytics |

Baseline sanity (June, healthy CSEs): P1 share 2–32%, SLA compliance 66–78%, escalations per high-severity case 0.09–0.9
(tracks each org's real TP rate), critical-asset alert coverage 57–71%.

## Data sources

| Source | Real? | Used for |
|---|---|---|
| [Microsoft GUIDE](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) (CDLA-2.0) | Yes — 6.1k orgs, 1M incidents | alerts, cases, detectors, ATT&CK techniques, dispositions, remediation, assets; OrgIds → pseudo-CSEs |
| [ServiceNow incident log, UCI](https://archive.ics.uci.edu/dataset/498/incident+management+process+enriched+event+log) (CC BY 4.0) | Yes — 24,918 incidents | lifecycle timing, reassignment/reopen, SLA distributions |
| [MITRE ATT&CK v19.2](https://github.com/mitre-attack/attack-stix-data) | Reference | expected tactic coverage, technique → log source (negative space) |

Generated (no public source exists, documented in `schema.yaml` as `prov: generated`): sector labels,
asset criticality, declared controls, self-reported KPIs, analyst notes, escalation records.
Sensitive fields (IPs, hashes, URLs, accounts, geo) are dropped at ingest (§2 data minimisation).

## Traceability — SIH26157 requirement → signal

| Problem statement | Signals |
|---|---|
| A(i) acknowledged not investigated | EG01, EG09 |
| A(ii) / UC(i) closed unusually quickly | EG02 |
| A(iii) / UC(iii) critical closed without escalation | EG03 |
| A(iv) / UC(vii) template-driven investigations | EG04, AN02 |
| A(v) controls deployed but not monitored | EG06 |
| A(vi) / UC(viii) satisfying metrics without reducing risk | EG07, EG08 |
| UC(ii) repeat alerts without root-cause remediation | EG05, EG11 |
| B(i) / UC(iv) missing telemetry from critical systems | NS01 |
| B(ii), B(vi) absent alert categories vs comparable environments | NS02 |
| B(iii) missing investigation / escalation records | NS03, NS04 |
| B(iv) / UC(ix) low activity, inconsistent workload | NS05, AN04 |
| B(v) / UC(vi) monitoring blind spots | NS06, NS07 |
| FR-7 anomalies & previously unknown indicators | AN01, AN02, AN03 |
| FR-8 / UC(v) peer comparison & benchmarking | PD01, NS04, NS02 |
| FR-9 entity-level risk indicators | Supervisory Risk Indicator (8 capabilities) |
| FR-10 prioritise entities/controls/processes/alerts | review_queue levels |
| FR-11–14 explainability & traceability | per-signal rationale, stored score factors, hash-chained audit log |
| §8 validation vs expert review | injected ground truth; precision/recall@k vs random sampling and KPI-dashboard baselines |

## Connecting a real SOC

`python -m cyberlens.adapters` converts Splunk ES notable-event and ServiceNow incident exports into the submission
tables through editable YAML mappings, reports which fields the export could not supply, and hands over to the exporter
(minimise, pseudonymise, sign). Tested on synthetic exports with the standard column names, not on a live system. See
[`docs/ADAPTERS.md`](docs/ADAPTERS.md).

## Deployment constraints (§5)

Offline / air-gapped, no cloud, no SaaS, no external AI. Models are local scikit-learn
(Isolation Forest, 200–300 trees) explained by the features with the largest robust z-scores; CPU-only, runs in
under a minute on a 2-core / 3 GB machine; thresholds recalibrated offline from examiner decisions. The web UI
loads no external resources (fonts and scripts are bundled).
