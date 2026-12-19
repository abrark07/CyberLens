# SIH26157 requirement matrix

Each requirement of the problem statement we cite elsewhere in the project, how CyberLens meets it, where to see it, and
an honest status. **Covered** means built and tested; **Partly** means built with a stated limit; **Not done** means
outside the prototype. Clause numbers follow the references in `config/signals.yaml`.

*Cross-check needed:* the repository cites FR-4, 7, 8, 9, 10, 11–14 and 16 and §2, §3, §5, §8. If the official statement has
other numbered requirements (for example FR-1 to 3, 5, 6 or 15), add a row for each before submission.

## §3 A — Execution gaps (documented process vs operational evidence)

| Clause | Requirement | How it is met | Signals | See it | Status |
|---|---|---|---|---|---|
| A(i) | Alerts acknowledged but not investigated | Cases with acknowledgement and closure but no investigative step; bulk closure | EG01, EG09 | Case page, lifecycle timeline | Covered |
| A(ii), UC(i) | Cases closed unusually quickly | Closure time against priority-specific norms, with automation explained away only when the workflow is evidenced | EG02 | Finding page; decoy on the Validation page | Covered |
| A(iii), UC(iii) | Critical cases closed without escalation | Expected escalation (severity, CII) against recorded escalation | EG03 | CSE09 entity page | Covered |
| A(iv), UC(vii) | Template-driven investigations | Note diversity and analyst outlier detection | EG04, AN02 | Analyst page | Covered |
| A(v) | Controls deployed but not monitored | Declared-active control with no alerts, or alerts never handled, compared with the same control type at peers | EG06 | Control page | Covered |
| A(vi), UC(viii) | Metrics satisfied without reducing risk | SLA bunching; reported KPIs against KPIs rebuilt from records | EG07, EG08 | CSE11 entity page, "claims vs records" | Covered; small misstatements (under about 35%) are missed |
| UC(ii) | Repeat alerts without root-cause remediation | Same detector and asset repeating, closed without root cause or response | EG05, EG11 | Asset page | Covered |

## §3 B — Negative space (what should exist and does not)

| Clause | Requirement | How it is met | Signals | See it | Status |
|---|---|---|---|---|---|
| B(i), UC(iv) | Missing telemetry from critical systems | Critical assets that never alert, against a peer expectation | NS01 | Entity page | Covered |
| B(ii), B(vi) | Absent alert categories against comparable environments | ATT&CK-tactic coverage against peers | NS02 | Entity page, Signals | Covered |
| B(iii) | Missing investigation or escalation records | Records expected by case type that are absent | NS03, NS04 | Case page ("expected, missing") | Covered |
| B(iv), UC(ix) | Low activity, inconsistent workload | Alert volume per asset, workload outliers | NS05, AN04 | Entity page | Covered |
| B(v), UC(vi) | Monitoring blind spots | Collection gaps, critical-asset coverage | NS06, NS07 | Entity page | Covered |

## §4 Functional requirements

| Clause | Requirement | How it is met | See it | Status |
|---|---|---|---|---|
| FR-4 | Escalation and response weaknesses | Dedicated signals for escalation without response | EG10, EG11 | Covered |
| FR-7 | Suspicious operational patterns, previously unknown indicators | Isolation Forest, trend and outlier signals, with feature-level explanations | AN01 to AN04 | Covered |
| FR-8, UC(v) | Peer comparison and benchmarking | Robust-z comparison with other entities; peer evidence is one of seven evidence dimensions | Entity page | Partly: peer groups are small (3 per sector), so comparison is across all entities |
| FR-9 | Entity-level risk indicators | Supervisory Risk Indicator over 8 capabilities, per entity and month | Overview heatmap | Covered |
| FR-10 | Prioritise entities, controls, processes, alert samples | Four queue levels plus a separate "needs examiner judgement" queue | Review queues | Covered |
| FR-11 to 14 | Explainability and traceability | Every signal has a rationale; every score factor is stored; "what would change this finding"; evidence pack; hash-chained audit log | Finding page, Evidence pack | Covered |
| FR-16 | Trend analysis | Persistence across months, change detection, standing and new episodes | Finding page, Signals | Covered |

## §2, §5, §8 — Data, deployment, validation

| Clause | Requirement | How it is met | See it | Status |
|---|---|---|---|---|
| §2 | Data minimisation | Sensitive fields dropped at ingest; entity-side exporter strips unlisted columns, pseudonymises analysts and signs a manifest (Ed25519) | `exporter.py`, Pipeline page | Covered |
| §2 | Incomplete evidence | A data-quality score gates confidence and never raises risk alone; low scores force "ambiguous" | Pipeline page, data quality | Covered |
| §5 | Offline, no cloud, no external AI | Local scikit-learn models; CPU only; bundled fonts and scripts; air-gapped install from a wheels folder | README, Docker | Covered; the Docker image has not been built on a second machine |
| §5 | Integration with real SOC exports | A documented column mapping and an adapter for generic CSV and JSON exports | `adapters/`, `docs/ADAPTERS.md` | Partly: tested on a synthetic export, not on a live SIEM |
| §8 | Validation against expert review | Planted ground truth; blind trials on unseen entities; null corpus; ablation; sensitivity; blind examiner review kit | Validation page, `docs/BLIND_TRIAL.md` | Partly: the independent examiner review still needs real examiners |
