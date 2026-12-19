# Case review: instructions for examiners

You are being asked to review 60 closed security-operations cases, working alone, in about 45 to 60 minutes. You do not
need to know anything about the tool that produced them, and please do not look at it.

**What each row is.** One case handled by a security operations centre (SOC): how serious it was, how long it took, and
which steps are on record (investigation steps, escalation, response, remediation, root cause, closure). Values come
straight from the SOC's own records.

**Your task.** For each case, decide from the facts alone whether the SOC's handling shows an *execution gap* that a
supervisor should follow up. Examples: a serious alert closed without investigation, escalation or response; a closure so
fast it is not credible; records that should exist but are missing.

In the column `examiner_verdict` write exactly one of:

- `concern`: a supervisor should follow this up
- `no_concern`: handling looks reasonable for this case
- `unsure`: the facts are not enough to say

Add a short reason in `examiner_note` if you like (optional). Please use your own judgement and do not discuss cases with
other examiners until everyone has finished: independent answers are the point.

**Column guide.** `priority` P1 (highest) to P4. `time_to_ack_min` and `time_to_close_min` are minutes. `sla_target_min`
is the time the SOC had to close the case. `n_investigative` counts real investigation actions, `n_notes` analyst notes.
`has_escalation`, `has_response`, `has_remediation` and `root_cause_recorded` are True or False. `any_cii` marks cases
touching critical information infrastructure.

Save your file as `pack_<your initials>.csv` and send it back unchanged in format (keep all columns and the `item` order).
