# data/

`submissions/` (the demo corpus), `ground_truth/` and `reference/` are committed. Everything else is downloaded or generated and listed in `.gitignore`.

| Folder | In git | What it is |
|---|---|---|
| `reference/` | yes | MITRE ATT&CK v19.2 technique / tactic tables used for expected-evidence checks |
| `ground_truth/` | yes | Answer key for the evaluation corpus (11 injected weaknesses + 1 decoy). Used only by validation, never by the analytics |
| `raw/` | no | Source downloads: `guide/GUIDE_Train.csv` (Microsoft GUIDE, Kaggle) and `servicenow/incident_event_log.csv` (UCI) |
| `interim/` | no | Minimised parquet extracted from the raw files (sensitive columns dropped) |
| `submissions/` | yes (~150 MB) | Generated pseudo-CSE submissions: `<CSE>/<YYYY-MM>/<table>.csv.gz` plus a signed `manifest.json` / `manifest.sig` |
| `keys/` | no | Private signing keys of the pseudo-entities. Never commit |
| `warehouse/` | no | Pipeline output (Parquet), validation results and the hash-chained audit log |
| `app/` | no | Examiner decisions (SQLite) and pipeline run history |

Rebuild the corpus and results with the steps in the top-level README ("Build the evaluation corpus").
