"""Printable evidence pack for one finding: a single self-contained HTML page an examiner can print to PDF and attach to a report.

It restates the finding, the independent evidence behind it, the signals, the priority arithmetic, what would clear or strengthen it,
the examiner decisions, and where the underlying data came from (file hashes, signature status). A SHA-256 of the pack body and
the audit-chain position are printed on the page, and the generation is itself written to the audit log.
"""
from __future__ import annotations
import hashlib, html, time
import pandas as pd
from ..pipeline import common
from ..pipeline.common import log_event, verify_audit_log

e = lambda x: html.escape("" if x is None else str(x))
DIM = {"process": "Workflow evidence", "lifecycle": "Lifecycle timing", "peer": "Peer comparison", "temporal": "Persistence",
       "coverage": "Coverage", "declared": "Declared vs observed", "data_quality": "Data quality"}

CSS = """body{font:14px/1.5 'Public Sans',Segoe UI,Arial,sans-serif;color:#1b2430;max-width:900px;margin:24px auto;padding:0 20px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:22px 0 6px;border-bottom:1px solid #c9d1db;padding-bottom:3px;text-transform:uppercase;letter-spacing:.04em;color:#34475e}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border-bottom:1px solid #e1e6ed;padding:4px 6px;text-align:left;vertical-align:top}th{color:#53657c;font-weight:600}
.muted{color:#5f7086}.tag{display:inline-block;padding:1px 8px;border:1px solid #9aa9bb;border-radius:10px;font-size:12px}.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
.foot{margin-top:28px;padding-top:10px;border-top:2px solid #34475e;font-size:12px}@media print{body{margin:0}}"""


def rows(cols, data):
    h = "".join(f"<th>{e(c)}</th>" for c in cols)
    b = "".join("<tr>" + "".join(f"<td>{e(v)}</td>" for v in r) + "</tr>" for r in data)
    return f"<table><tr>{h}</tr>{b}</table>"


def provenance_for(cse, period):
    out = {"files": [], "prov": None}
    mp = common.WAREHOUSE / "manifest" / f"{cse}_{period}.parquet"
    if mp.exists():
        m = pd.read_parquet(mp); out["files"] = [(r.table, r.file_name, r.record_count, r.sha256) for r in m.itertuples() if isinstance(r.sha256, str)]
    pp = common.WAREHOUSE / "provenance" / f"{cse}_{period}.parquet"
    if pp.exists(): out["prov"] = pd.read_parquet(pp).iloc[0].to_dict()
    return out


def build(f: dict, decisions: list[dict], examiner_label: str = "") -> tuple[str, str]:
    """Returns (html, pack_sha256)."""
    res = f["resolution"]; sf = f["score_factors"]; entity = f["level"] == "entity"
    ok, n_audit = verify_audit_log() if (common.WAREHOUSE / "audit_log.jsonl").exists() else (True, 0)
    pv = provenance_for(f["cse_id"], f["period"])
    parts = [f"<h1>{e(f['capability_name'])} — {e(f['cse_id'])}</h1>",
             f"<div class='muted'>{e(f['level']).title()} finding {e(f['finding_id'])} · {e(f['period'])} · target {e(f['target_id'])} · "
             f"<span class='tag'>{e(f['status'].replace('_', ' '))}</span> · priority score {sf['score']:.2f}</div>",
             "<h2>Summary</h2>", f"<p>{e(f['rationale'])}</p>", f"<p class='muted'>{e(res['status_note'])}</p>",
             "<h2>Independent evidence</h2>"]
    sup = [d for d in (f.get("supporting_dims") or "").split("|") if d]
    con = [d for d in (f.get("contradicting_dims") or "").split("|") if d]
    parts.append("<p>Supporting: " + (", ".join(e(DIM.get(d.replace('(context)', ''), d) + (" (context)" if "(context)" in d else "")) for d in sup) or "none") +
                 ". Contradicting: " + (", ".join(e(DIM.get(d, d)) for d in con) or "none") + ".</p>")
    if entity and f.get("evidence"):
        parts.append(rows(["Dimension", "Basis", "Evidence", "Strength", "Counted"],
                          [(("Against: " if x["polarity"] < 0 else "") + DIM.get(x["dimension"], x["dimension"]), x["basis"], x["note"], f"{x['strength']:.2f}", "yes" if x["counted"] else "no (same basis)") for x in f["evidence"]]))
    elif f.get("evidence"):
        parts.append("<ul>" + "".join(f"<li>{e(x)}</li>" for x in f["evidence"]) + "</ul>")
    parts += ["<h2>Priority arithmetic</h2>",
              rows(["Impact", "Evidence strength", "Corroboration", "Persistence", "Data quality", "Score"],
                   [[f"{sf['f_impact']:.2f}", f"{sf['f_strength']:.2f}", f"{sf['f_corroboration']:.2f}", f"{sf['f_persistence']:.2f}", f"{sf['f_dq']:.2f}", f"{sf['score']:.3f}"]]),
              "<p class='muted'>score = impact × strength × corroboration × persistence × data quality ÷ 1.75</p>"]
    if res["counterfactuals"]:
        parts += ["<h2>Which evidence carries this finding</h2>",
                  rows(["If this evidence were absent", "Status would become", "Score would be"],
                       [(c["label"], c["status_without"].replace("_", " "), f"{c['score_without']:.3f} (now {c['score_now']:.3f})") for c in res["counterfactuals"]])]
    if res["would_clear"]:
        parts += ["<h2>What would clear it</h2>", rows(["Signal", "Record that would contradict it"], [(f"{c['signal_id']} {c['signal_name']}", c["evidence_to_request"]) for c in res["would_clear"]])]
    if res["look_next"]:
        parts += ["<h2>Not yet examined</h2>", "<ul>" + "".join(f"<li><b>{e(x['label'])}.</b> {e(x['how'])}</li>" for x in res["look_next"]) + "</ul>"]
    parts += [f"<h2>Signals behind it ({min(25, len(f['signals']))} of {f['signal_count']})</h2>",
              rows(["Signal", "Target", "Dimension", "Observation", "Strength"],
                   [(f"{s['signal_id']} {s['signal_name']}", s["target_id"], DIM.get(s["dimension"], s["dimension"]), s["rationale"], f"{s['strength']:.2f}") for s in f["signals"][:25]])]
    parts += ["<h2>Examiner decisions</h2>",
              rows(["When", "Examiner", "Decision", "Note"], [(d["ts"].replace("T", " "), d["examiner"], d["decision"], d["note"]) for d in decisions]) if decisions
              else "<p class='muted'>No decision recorded yet.</p>"]
    parts += ["<h2>Data provenance</h2>"]
    if pv["prov"]:
        parts.append(f"<p>Submission signature: <b>{e(pv['prov']['status'].replace('_', ' '))}</b>. {e(pv['prov']['detail'])}</p>")
    if pv["files"]:
        parts.append(rows(["Table", "File", "Records", "SHA-256 of the file as received"], [(a, b, c, d) for a, b, c, d in pv["files"]]))
    body = "\n".join(parts)
    digest = hashlib.sha256(body.encode()).hexdigest()
    foot = (f"<div class='foot'><div>Pack SHA-256 (of the content above): <span class='mono'>{digest}</span></div>"
            f"<div>Audit chain: {'intact' if ok else 'BROKEN'}, {n_audit} entries verified at generation.</div>"
            f"<div class='muted'>Generated {time.strftime('%Y-%m-%d %H:%M:%S')} by CyberLens · every statement above is computed from the submitted records and the published rules; nothing is model-generated text.</div></div>")
    page = f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Evidence pack {e(f['finding_id'])}</title><style>{CSS}</style></head><body>{body}{foot}</body></html>"
    return page, digest


def generate(f, decisions, who="examiner") -> tuple[str, str]:
    page, digest = build(f, decisions)
    log_event("evidence_pack", finding_id=f["finding_id"], cse_id=f["cse_id"], period=f["period"], pack_sha256=digest, requested_by=who)
    return page, digest
