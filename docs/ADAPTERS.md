# Connecting a real SOC: adapters

CyberLens takes eight tables in the schema of `config/schema.yaml` (see `data/README.md`). A real SOC does not export in
that shape, so `src/cyberlens/adapters.py` converts the common exports, and the exporter then minimises and signs them.

```
SOC tool export  --adapters-->  schema tables (CSV)  --exporter pack-->  signed, minimised submission  -->  CyberLens
```

```bash
python -m cyberlens.adapters list
python -m cyberlens.adapters convert --profile splunk_es_notable --src export/ --cse CSE01 --period 2026-10 --out raw_export/
python -m cyberlens.exporter pack --src raw_export/ --cse CSE01 --period 2026-10 --key keys/CSE01.private.pem \
       --out data/submissions/CSE01/2026-10 --salt-file keys/CSE01.salt --hash-notes
```

## Profiles

| Profile | Source | Produces | Cannot supply (take from elsewhere) |
|---|---|---|---|
| `splunk_es_notable` | Splunk ES notable events (CSV) | alerts, cases, dispositions | assets, controls, investigation events, escalations, profile |
| `servicenow_incident` | ServiceNow `incident` table (CSV or JSON) | cases, dispositions, escalations | alerts, assets, controls, investigation events, profile |

A profile is a YAML file in `config/adapters/`: which source column feeds which schema field, value maps (for example
`urgency: critical` to `severity: critical`, `1 - Critical` to `P1`), constants, grouping (one case per incident id) and
datetime normalisation to ISO 8601. To support another tool or local field names, copy a profile and edit the right-hand
names; no code changes are needed.

## What the adapter will not do

- **Invent data.** A field the export cannot supply stays empty. `adapter_report.json` lists every field that is missing,
  and the quality gate lowers that submission's data-quality score, which caps its findings at "ambiguous" below 0.6.
  Missing evidence shows up as weaker conclusions, not as made-up values.
- **Replace the other tables.** Alerts, case records, workflow events, escalations, dispositions, the asset list and the
  declared control register usually live in different systems; a complete submission combines several exports.

## Status

Tested on exports with the standard column names, built from scratch for the tests (`tests/test_11_adapters.py`): conversion,
period filtering, one case per incident, value maps, a missing source column reported rather than invented, and a full
pass through packing, signing and the quality gate. **Not tested against a live Splunk or ServiceNow instance**, whose
field names vary by version and local configuration; expect to adjust a profile on first use.
