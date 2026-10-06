# CyberLens — Validation report

Validation follows SIH26157 §8: the tool is compared against findings an expert manual review would make. In the evaluation corpus these are the documented injected weaknesses (`data/ground_truth/injections.csv`), which the analytics never read. Baselines represent current practice: **random sampling** of alerts/cases, an **audit heuristic** (sample high-severity SLA breaches), and **KPI dashboards** (self-reported and observed KPIs).

## 1. Alert-sample prioritisation (per period, averaged)

| Review budget k | CyberLens precision | Audit-heuristic precision | Random precision | CyberLens recall | Random recall |
|---|---|---|---|---|---|
| 25 | 98.7% | 0.0% | 1.33% | 2.7% | 0.02% |
| 50 | 97.3% | 0.0% | 1.65% | 5.4% | 0.06% |
| 100 | 96.8% | 0.3% | 1.53% | 10.9% | 0.12% |
| 200 | 94.2% | 0.7% | 1.53% | 20.7% | 0.22% |

## 2. Entity prioritisation

| Method | AUC (weak vs clean entity-periods) | Hit@3 per period |
|---|---|---|
| CyberLens Supervisory Risk Indicator | 0.872 | 94% |
| KPI dashboard — observed KPIs | 0.552 | 78% |
| KPI dashboard — self-reported KPIs | 0.280 | 67% |

Base rate of weak entity-periods: 69%. AUC 0.5 = no better than chance.

## 3. Detection by weakness type

| Injected weakness | CSE(s) | Level | Targets | Detected by a signal | Corroborated | Partially | Contradictory | Capability finding in first injected period |
|---|---|---|---|---|---|---|---|---|
| DECOY-FASTAUTO | CSE04 | case | 6482 | 100% | 0% | 0% | 100% | no |
| INJ-BULK | CSE06 | analyst | 1 | 100% | 100% | 0% | 0% | yes |
| INJ-BULK | CSE06 | case | 60 | 98% | 0% | 98% | 0% | yes |
| INJ-DEADCTRL | CSE07 | control | 6 | 100% | 83% | 17% | 0% | yes |
| INJ-DROP | CSE12 | entity | 1 | 100% | 100% | 0% | 0% | yes |
| INJ-ESCNORESP | CSE02 | case | 1386 | 100% | 0% | 100% | 0% | yes |
| INJ-FASTCLOSE | CSE03 | case | 2780 | 100% | 100% | 0% | 0% | yes |
| INJ-FASTCLOSE | CSE03 | entity | 3 | 100% | 100% | 0% | 0% | yes |
| INJ-KPI-LIE | CSE03,CSE11 | entity | 12 | 100% | 25% | 58% | 0% | no |
| INJ-NOESC | CSE09 | case | 3522 | 99% | 22% | 77% | 0% | yes |
| INJ-NOESC | CSE09 | entity | 6 | 100% | 83% | 17% | 0% | yes |
| INJ-NOTACTIC | CSE10 | entity | 6 | 100% | 0% | 83% | 0% | no |
| INJ-REPEAT | CSE08 | asset | 25 | 100% | 100% | 0% | 0% | yes |
| INJ-SILENT | CSE01 | asset | 396 | 83% | 67% | 17% | 0% | no |
| INJ-TEMPLATE | CSE05 | analyst | 4 | 100% | 75% | 25% | 0% | yes |

`DECOY-FASTAUTO` is legitimate automation (fast but fully evidenced): the correct outcome is **contradictory**, i.e. routed to an examiner rather than reported as a weakness.

## 4. Workload

- Analysed: 854,235 alerts and 504,151 cases → 83,526 signals → 78,400 findings (6,389 corroborated).
- Routed for review: ~129 prioritised items per period (+25 examiner-judgement items) — a 649.7x reduction versus the case population.

## 5. Additional supervisory insights (not injected)

25 corroborated entity-level findings fall in capabilities that no injected weakness explains — they arise from patterns already present in the real GUIDE data (e.g. organisations that never raise Exfiltration or Lateral-Movement alerts, low critical-asset coverage). They are reported, not suppressed — the problem statement asks for previously unknown indicators. Examples:

- **CSE05 2026-06 — Security Operations**: Security Operations at CSE05 (2026-06): [peer] 58 silent critical assets signals (23.9% of negative space base) vs peer median 20.9% (z=+7.5); [temporal] Security Operations concerns at CSE05 persist for 3 consecutive periods; [coverage] Only 76% of CSE05's cr
- **CSE05 2026-06 — Threat Detection**: Threat Detection at CSE05 (2026-06): [peer] 58 silent critical assets signals (23.9% of negative space base) vs peer median 20.9% (z=+7.5); [temporal] Threat Detection concerns at CSE05 persist for 3 consecutive periods; [coverage] Only 76% of CSE05's critical
- **CSE06 2026-09 — Security Operations**: Security Operations at CSE06 (2026-09): [coverage] Only 72% of CSE06's critical IT assets produced any alert; peers with IT estates median 79% (z=-7.0).; [peer] CSE06 is a multivariate outlier in 2026-09; main drivers: inv_missing_rate (+8.5), crit_coverage (-
- **CSE06 2026-09 — Threat Detection**: Threat Detection at CSE06 (2026-09): [temporal] Threat Detection concerns at CSE06 persist for 6 consecutive periods; [coverage] Only 72% of CSE06's critical IT assets produced any alert; peers with IT estates median 79% (z=-7.0).; [peer] CSE06's fp_rate is 0.
- **CSE07 2026-07 — Incident Response**: Incident Response at CSE07 (2026-07): [process] systemic: 38 of 61 eligible (62%); [peer] 38 critical alert closed without escalation signals (62.3% of execution gap base) vs peer median 25.0% (z=+2.6); [temporal] Incident Response concerns at CSE07 persist fo
- **CSE08 2026-05 — Threat Detection**: Threat Detection at CSE08 (2026-05): [peer] CSE08's fp_rate is 0.373 vs peer median 0.00633 (+43.7 robust z, all_cse baseline).; [coverage] No Exfiltration alerts at CSE08; Exfiltration: 9 of 11 peers.; [temporal] Threat Detection concerns at CSE08 persist for
- **CSE11 2026-05 — Threat Detection**: Threat Detection at CSE11 (2026-05): [peer] CSE11's fp_rate is 0.659 vs peer median 0.00633 (+77.8 robust z, all_cse baseline).; [coverage] No UnwantedSoftware alerts at CSE11; UnwantedSoftware: 9 of 11 peers.; [temporal] Threat Detection concerns at CSE11 per
- **CSE11 2026-06 — Cyber Resilience**: Cyber Resilience at CSE11 (2026-06): [temporal] Cyber Resilience concerns at CSE11 persist for 3 consecutive periods; [coverage] Only 71% of CSE11's critical OT assets produced any alert; peers with OT estates median 78% (z=-2.5).; [peer] CSE11's root_cause_ra

## 6. What triangulation adds (ablation)

The same signals ranked three ways. *Signal strength only* is what an anomaly detector alone would do; *impact x strength* adds severity but no corroboration; *CyberLens score* requires independent corroboration. Precision of the top-k cases, averaged over periods:

| Ranking | k=25 | k=50 | k=100 | k=200 |
|---|---|---|---|---|
| CyberLens score (with triangulation) | 98.7% | 97.3% | 96.8% | 94.2% |
| Impact x strength (no corroboration) | 18.0% | 14.0% | 11.5% | 14.8% |
| Signal strength only (no triangulation) | 20.7% | 21.0% | 20.2% | 22.7% |
| Audit heuristic (SLA breaches) | 0.0% | 0.0% | 0.3% | 0.7% |

Decoy test: 6,482 legitimate fast-automation cases look like weaknesses to single-signal detection (6,482 raised a signal). CyberLens reported 0 as weaknesses and routed 6,482 to an examiner as contradictory evidence.

## 7. Examiner effort to find the weaknesses

Median cases an examiner must review, per period, to find 50% / 80% of the true weaknesses:

| Method | to find 50% | to find 80% |
|---|---|---|
| CyberLens ranking | 754 (0.9% of cases) | 1,148 (1.4% of cases) |
| Signal strength only | 1,524 (1.8% of cases) | 2,097 (2.6% of cases) |
| Random sampling (current practice) | 42,437 (50.0% of cases) | 67,899 (80.0% of cases) |
| Audit heuristic | 43,738 (51.4% of cases) | 48,347 (57.2% of cases) |

## 8. Assurance sampling of the cases CyberLens did not flag

A random sample of 58 unflagged cases per entity-period detects, with 95% confidence, any weakness affecting at least 5% of them (exact hypergeometric sizing). Checked against the injected truth: the unflagged stratum's real miss rate had median 0.00% and maximum 0.33% across 72 entity-periods; 71 of 71 clean samples carried an upper bound that held. No entity-period was actually exposed at the 5% level, so the detection power is established by the sizing arithmetic, not by an observed catch.

## 9. Sensitivity to threshold choices

Every numeric detector threshold scaled together; signals, triangulation and prioritisation re-run end to end in an isolated warehouse.

| Scale | Entity AUC | Hit@3 | Rank correlation with baseline | Top-3 overlap | Case precision@50 | Weaknesses actionable | Decoy not reported |
|---|---|---|---|---|---|---|---|
| x0.8 | 0.878 | 94% | 0.93 | 94% | 98.7% | 96% | 100% |
| x0.9 | 0.873 | 94% | 0.95 | 89% | 98.0% | 96% | 100% |
| x1.0 | 0.877 | 94% | 1.00 | 100% | 98.7% | 96% | 100% |
| x1.1 | 0.873 | 100% | 0.95 | 83% | 98.7% | 92% | 100% |
| x1.2 | 0.886 | 100% | 0.95 | 89% | 99.0% | 91% | 100% |

## Caveats

- Ground truth is injected, so results show the method recovers known weakness patterns; field validation against NCIIPC expert reviews is the next step (expert accept/refine/dismiss decisions are logged for recalibration).
- Several data elements are generated (see README data card); detection quality on those signals depends on the generator's realism.
- The audit-heuristic baseline is a simple stand-in for current practice, not a description of any agency's audit method; random sampling is the fair baseline.
- The sensitivity analysis moves all thresholds together; one-at-a-time sensitivity of each detector is not reported.
