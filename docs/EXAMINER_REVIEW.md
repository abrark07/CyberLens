# Blind examiner review: how to run it

This is the one check that removes the circularity in our validation: people who did not write the detectors judge real
cases without seeing CyberLens's verdicts. It needs 2 or 3 people with SOC or audit experience (mentors, faculty, a
friendly practitioner) and about an hour each.

1. Give each examiner **only** `review/pack.csv` and `review/INSTRUCTIONS.md`. Keep `review/pack.key.json` (it holds
   CyberLens's verdicts) to yourselves. The pack holds 60 cases from 2026-09: some CyberLens flagged, some it sent to
   "needs judgement", and some it did not flag, shuffled together.
2. Each examiner works alone and returns `pack_<initials>.csv`.
3. Score: `python scripts/validation/blind_review.py score --key review/pack.key.json pack_A.csv pack_B.csv pack_C.csv`.
   This writes `docs/BLIND_REVIEW.md` (agreement, Cohen's kappa, CyberLens's precision against the examiners, concerns
   CyberLens missed, agreement between examiners).
4. Put the result on the slide and in the README **whatever it is**. Report the number of examiners and cases (60 cases
   and 2 or 3 people is a pilot, not proof) and say how often examiners disagreed with each other: if they agree with
   each other less than with CyberLens, that is worth saying too. A low score with an honest account of why is more
   credible to a panel than a missing check.
5. Regenerate the PDFs and slides afterwards (`python docs/src/render.py`).

The key file and the examiners' returned sheets are in `.gitignore`; do not commit them before the result is final.
