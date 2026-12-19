# Two-minute demo: video and voice-over

`docs/CyberLens_demo.mp4` (1:55, 1080p, captions burnt in, no audio) was filmed from the running app with the
committed demo corpus. To add a voice-over, record the lines below over it, one per scene; each scene is 8.6 s and the cards are 6 s.

| Time | Screen | Voice-over |
|---|---|---|
| 0:00 | Title | CyberLens is a supervisory analytics tool for NCIIPC. Its rule: an anomaly is not a finding. |
| 0:06 | Overview | Twelve critical-sector entities, six months, 854,000 real alerts. The heatmap shows where supervisors should look first. |
| 0:15 | Review queues | Examiners get prioritised work: entities, controls, processes and case samples, each with its evidence. |
| 0:23 | Entity CSE03 | CSE03 closed 595 cases in the last tenth before the deadline and 28 just after: twenty-one times the peer rate. It reports a 56-minute response time; its records show 139. |
| 0:32 | Finding | The finding is corroborated by four independent kinds of evidence, and every factor of its priority is shown. |
| 0:40 | What would change it | Here is the evidence that carries it, and the record that would clear it. This is rule-based text, not generated. |
| 0:49 | Case drill-down | Down to a single case: a critical alert closed in under three minutes, with no response on record. |
| 0:58 | Claims vs records | CSE11 claims a 2.1-hour close time and 88 percent SLA compliance. Its own records show 5.3 hours and 68 percent. |
| 1:06 | Decoy | We planted healthy automation that looks suspicious. CyberLens flags none of it and routes it all to an examiner. |
| 1:15 | Assurance sampling | We also sample what CyberLens did not flag. If 58 cases are clean, under 5 percent are affected, at 95 percent confidence. |
| 1:23 | Evidence pack | Each finding exports as one printable page, with file hashes and its place in the audit chain. |
| 1:32 | Validation | 97.7 percent of the sampled cases are real weaknesses, against 1.7 percent at random. Without triangulation, the same signals reach 30. |
| 1:40 | Pipeline | Signed submissions come in, the analysis runs on one offline machine, and every action is in a tamper-evident log. |
| 1:49 | Close | CyberLens. Find it, prove it, prioritise it. |

To re-film after UI changes, start the app (`bash start.sh`) and run `bash scripts/demo_video/make_video.sh`.
The scene list and captions are in `scripts/demo_video/shoot.py`.
