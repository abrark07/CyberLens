"""Stage 3: build pseudo-CSE periodic submissions from real GUIDE alerts + ServiceNow lifecycle
distributions, then plant the documented weaknesses (config/corpus.yaml -> injections).

Outputs  data/submissions/<CSE>/<YYYY-MM>/*.csv.gz   (what the analytics pipeline sees)
         data/ground_truth/injections_<CSE>.csv   (validation answer key; never read by analytics)

Resumable per CSE:  python build_corpus.py [CSE01 CSE02 ...] [--force]
"""
from __future__ import annotations
import os
import sys, hashlib, json, pathlib
import warnings; warnings.filterwarnings("ignore", category=DeprecationWarning)
import numpy as np, pandas as pd, yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
CFG = yaml.safe_load(open(ROOT / "config/corpus.yaml"))
# blind trials (scripts/validation/blind_trial.py) swap in a different injection plan and write to a scratch folder;
# the analytics never see either the plan or the answer key
if os.environ.get("CYBERLENS_INJECTIONS"):
    CFG["injections"] = yaml.safe_load(open(os.environ["CYBERLENS_INJECTIONS"]))["injections"]
_OUT = os.environ.get("CYBERLENS_CORPUS_OUT")
ROSTER = {r["cse_id"]: r for r in CFG["pseudo_cse"]["roster"]}
PERIODS = ["2026-04", "2026-05", "2026-06", "2026-07", "2026-08", "2026-09"]
SUB = pathlib.Path(_OUT) / "submissions" if _OUT else ROOT / "data/submissions"
GT = pathlib.Path(_OUT) / "ground_truth" if _OUT else ROOT / "data/ground_truth"
GZ = {"method": "gzip", "compresslevel": 3, "mtime": 0}   # deterministic bytes -> stable sha256 across machines

ALERTS = pd.read_parquet(ROOT / "data/interim/guide_alerts_selected.parquet")
SN = pd.read_parquet(ROOT / "data/interim/servicenow_lifecycle.parquet")

# ---------------------------------------------------------------- lifecycle model constants
SEV_BASE = {  # GUIDE category -> tactic-stage severity (signals.yaml: severity_rule)
    **dict.fromkeys(["InitialAccess", "Execution", "Discovery", "SuspiciousActivity", "Persistence",
                     "DefenseEvasion", "UnwantedSoftware", "Collection", "Weaponization"], 1),
    **dict.fromkeys(["PrivilegeEscalation", "CredentialAccess", "LateralMovement", "CommandAndControl",
                     "Malware", "CredentialStealing", "Exploit", "WebExploit", "Exfiltration"], 2),
    **dict.fromkeys(["Impact", "Ransomware"], 3)}
SEV = np.array(["low", "medium", "high", "critical"])
PRIO_OF_SEV = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}
SLA_MIN = {"P1": 480, "P2": 1440, "P3": 4320, "P4": 10080}          # resolution SLA targets
SOC_MEDIAN_TTR = {"P1": 180, "P2": 480, "P3": 1440, "P4": 2880}     # SOC-realistic medians
ACK_MEDIAN = {"P1": 10, "P2": 20, "P3": 60, "P4": 180}
DISP = {"TruePositive": "true_positive", "BenignPositive": "benign_positive",
        "FalsePositive": "false_positive", None: "undetermined"}
ESC_P = {("P1", "true_positive"): .9, ("P1", "undetermined"): .7, ("P1", "benign_positive"): .2, ("P1", "false_positive"): .05,
         ("P2", "true_positive"): .6, ("P2", "undetermined"): .4, ("P2", "benign_positive"): .1, ("P2", "false_positive"): .02,
         ("P3", "true_positive"): .15}
ROOT_CAUSE_P = {"true_positive": .85, "benign_positive": .6, "false_positive": .4, "undetermined": .2}
CLOSE_CODE = {"true_positive": "resolved_remediated", "benign_positive": "benign_expected_activity",
              "false_positive": "false_positive_tuning", "undetermined": "closed_insufficient_info"}
INV_ACTIONS = np.array(["enrich", "query_logs", "scope_assets", "request_info"])
CONTROL_LOGSRC = {"edr": "edr_telemetry", "ndr": "netflow", "ids_ips": "ids_events", "firewall": "firewall_logs",
                  "email_gateway": "mail_gateway_logs", "iam_monitoring": "idp_signin_logs",
                  "cloud_posture": "cloud_audit_logs", "siem_correlation": "siem_correlation",
                  "ot_monitoring": "ot_network_monitor", "dlp": "dlp_events"}
EXPECTED_LS = {"workstation": ["edr_telemetry"], "server": ["edr_telemetry", "netflow"], "database": ["edr_telemetry", "dlp_events"],
               "network_device": ["netflow", "firewall_logs"], "identity_system": ["idp_signin_logs"],
               "mail_system": ["mail_gateway_logs"], "cloud_resource": ["cloud_audit_logs"],
               "ot_controller": ["ot_network_monitor"], "hmi": ["ot_network_monitor", "edr_telemetry"]}

# analyst-note vocabulary (normal analysts write varied, case-specific notes)
N_VERB = ["Reviewed", "Triaged", "Checked", "Analysed", "Validated", "Looked into", "Examined", "Correlated"]
N_FIND = ["process tree shows signed parent", "sign-in from known corporate range", "URL reputation clean on sandbox detonation",
          "hash matches internal tooling", "user confirmed activity via call", "no lateral connections in netflow",
          "matching IOC in TI feed", "mailbox rule created by attacker", "beaconing interval ~60s to rare domain",
          "credential use outside business hours", "script launched from temp folder", "multiple failed MFA prompts",
          "scheduled task persisted payload", "data staged to external share", "duplicate of earlier case"]
N_ACT = ["no further action", "account disabled and password reset", "host isolated pending reimage", "domain blocked at proxy",
         "tuning request raised for rule", "escalated to IR for scoping", "user awareness note sent", "blocked sender and purged mail"]
TEMPLATES = ["Checked alert. Nothing suspicious found. Closing.", "Reviewed. Benign activity. No action required.",
             "False positive as per standard procedure. Closed."]


def h(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()[:12]


def sn_sampler(col: str):
    pools = {p: SN.loc[(SN.priority == p) & SN[col].notna() & (SN[col] >= 0), col].to_numpy() for p in SLA_MIN}
    return lambda rng, prio: np.array([rng.choice(pools[p]) for p in prio])


TTR_POOL = {p: SN.loc[(SN.priority == p) & (SN.ttr_min > 0), "ttr_min"].to_numpy() for p in SLA_MIN}
TTR_SCALE = {p: SOC_MEDIAN_TTR[p] / np.median(TTR_POOL[p]) for p in SLA_MIN}
sample_reassign, sample_reopen, sample_nev = sn_sampler("reassignment_count"), sn_sampler("reopen_count"), sn_sampler("n_events")


# ---------------------------------------------------------------- static per-CSE world
def build_world(cse: str, rng: np.random.Generator):
    r = ROSTER[cse]; a = ALERTS[ALERTS.org == str(r["guide_org"])].copy()
    a = a[a.groupby("incident").alert.transform("size") <= 200]       # drop pathological mega-incidents
    # logical (non-device) assets for identity / mail / perimeter evidence
    et = a.entity_types.fillna("")
    logical = np.where(et.str.contains("Mail"), f"{cse}-AS-MAIL",
              np.where(et.str.contains("CloudLogon|CloudApplication|AzureResource"), f"{cse}-AS-IDP",
              np.where(et.str.contains("User") & ~et.str.contains("Machine"), f"{cse}-AS-IDP", f"{cse}-AS-PERIM")))
    a["asset_id"] = np.where(a.device.notna(), cse + "-AS-" + a.device.fillna(""), logical)
    # inventory: alerting devices + 25% never-alerting devices
    dev = a.loc[a.device.notna()].groupby("asset_id").size().rename("n_alerts").reset_index()
    extra = pd.DataFrame({"asset_id": [f"{cse}-AS-X{i:05d}" for i in range(int(len(dev) * .25))], "n_alerts": 0})
    inv = pd.concat([dev, extra], ignore_index=True)
    u = rng.random(len(inv))
    inv["asset_type"] = np.select([u < .62, u < .87, u < .93], ["workstation", "server", "database"], "network_device")
    inv["environment"] = "it"
    if r["ot_environment"]:   # relabel ~12% of servers/workstations as OT (they keep their real alert history)
        ot = (rng.random(len(inv)) < .12) & inv.asset_type.isin(["workstation", "server"])
        inv.loc[ot, "asset_type"] = np.where(rng.random(ot.sum()) < .5, "ot_controller", "hmi")
        inv.loc[ot, "environment"] = "ot"
    crit = {"workstation": [.55, .35, .08, .02], "server": [.1, .35, .35, .2], "database": [0, .2, .4, .4],
            "network_device": [.1, .4, .35, .15], "ot_controller": [0, 0, .2, .8], "hmi": [0, .1, .5, .4]}
    inv["criticality"] = [rng.choice([1, 2, 3, 4], p=crit[t]) for t in inv.asset_type]
    logi = pd.DataFrame({"asset_id": [f"{cse}-AS-IDP", f"{cse}-AS-MAIL", f"{cse}-AS-PERIM"],
                         "asset_type": ["identity_system", "mail_system", "network_device"],
                         "environment": ["cloud", "cloud", "it"], "criticality": 4, "n_alerts": 1})
    inv = pd.concat([inv, logi], ignore_index=True)
    inv["is_cii"] = (inv.criticality == 4) & (inv.asset_type.isin(["ot_controller", "hmi", "database", "server", "identity_system"]) | (rng.random(len(inv)) < .3))
    inv["declared_monitored"] = rng.random(len(inv)) < .96
    inv.loc[inv.criticality >= 3, "declared_monitored"] = True
    inv["expected_log_sources"] = inv.asset_type.map(lambda t: "|".join(EXPECTED_LS[t]))
    inv["business_unit"] = rng.choice(["corporate", "operations", "finance", "engineering", "customer"], len(inv))
    inv["cse_id"] = cse
    # controls; detector -> control by majority evidence type
    def ctl(row):
        e = row.entity_types or ""
        if "Mail" in e: return "email_gateway"
        if row.category == "CommandAndControl": return "ndr"
        if any(k in e for k in ("Machine", "Process", "File")): return "edr"
        if "CloudLogon" in e or ("User" in e and "Ip" not in e): return "iam_monitoring"
        if "AzureResource" in e or "CloudApplication" in e: return "cloud_posture"
        return "ids_ips"
    a["_ctl"] = a.apply(ctl, axis=1)
    det_ctl = a.groupby("detector")._ctl.agg(lambda s: s.mode().iat[0])
    types = sorted(set(det_ctl) | {"firewall", "siem_correlation"} | ({"ot_monitoring"} if r["ot_environment"] else set()))
    controls = pd.DataFrame({"control_type": types})
    controls["control_id"] = cse + "-CT-" + controls.control_type.str.upper()
    controls["cse_id"] = cse
    controls["detector_ids"] = controls.control_type.map(lambda t: "|".join(sorted(det_ctl[det_ctl == t].index)))
    controls["scope_asset_types"] = controls.control_type.map({"edr": "workstation|server|database|hmi", "ndr": "server|network_device",
        "ids_ips": "network_device", "firewall": "network_device", "email_gateway": "mail_system", "iam_monitoring": "identity_system",
        "cloud_posture": "cloud_resource", "siem_correlation": "all", "ot_monitoring": "ot_controller|hmi", "dlp": "database"})
    controls["deployed_on"] = [str(pd.Timestamp("2023-01-01") + pd.Timedelta(days=int(d))) [:10] for d in rng.integers(0, 900, len(controls))]
    controls["declared_status"] = "active"
    a["source_control_id"] = cse + "-CT-" + a.detector.map(det_ctl).str.upper()
    a = a.merge(inv[["asset_id", "criticality", "environment", "is_cii"]], on="asset_id", how="left")
    a.loc[a.environment == "ot", "source_control_id"] = f"{cse}-CT-OT_MONITORING"
    a["log_source"] = a.source_control_id.str.split("-CT-").str[1].str.lower().map(CONTROL_LOGSRC)
    # severity rule
    base = a.category.map(SEV_BASE).fillna(1).astype(int)
    base += (a.criticality.fillna(1) >= 3).astype(int)
    base -= (a.suspicion.isna() & ~a.verdict.isin(["Malicious", "Suspicious"])).astype(int)
    a["severity"] = SEV[base.clip(0, 3).to_numpy()]
    culture = dict(speed=float(np.exp(rng.normal(0, .25))), esc=float(np.clip(rng.normal(1, .1), .8, 1.2)),
                   headcount=int(np.clip(round(a.incident.nunique() / 350), 6, 40)))
    analysts = [f"{cse}-AN{i:02d}" for i in range(culture["headcount"])]
    aw = rng.dirichlet(np.ones(len(analysts)) * 4)
    return a, inv.drop(columns="n_alerts"), controls, culture, analysts, aw


# ---------------------------------------------------------------- per-period sampling
def sample_period(a, period, k, rng):
    """Resample whole real incidents into the period (no within-month clones); keep time-of-day, shift date. Attributes untouched."""
    inc = a.groupby("incident").ts.min().rename("first")
    n = int(len(inc) * rng.uniform(.9, 1.1))
    p0 = pd.Timestamp(period + "-01"); days = (p0 + pd.offsets.MonthEnd(0)).day
    pool = inc.index.to_numpy()
    # without replacement up to the pool size (no cloned incidents within a month); top up with replacement beyond it
    chosen = rng.choice(pool, min(n, len(pool)), replace=False)
    if n > len(pool): chosen = np.r_[chosen, rng.choice(pool, n - len(pool), replace=True)]
    pick = pd.DataFrame({"incident": chosen, "day": rng.integers(0, days, n)})
    pick["case_key"] = k + pd.Series(range(n)).astype(str).str.zfill(6)
    s = pick.merge(a, on="incident").merge(inc, left_on="incident", right_index=True)
    off = (s.ts - s["first"]).clip(upper=pd.Timedelta(hours=72))
    s["created_at"] = p0 + pd.to_timedelta(s.day, unit="D") + (s["first"] - s["first"].dt.normalize()) + off
    s = s.drop(columns=["day", "first"]).sort_values(["case_key", "created_at"], ignore_index=True)
    s["alert_id"] = "XXX-ALT-" + period.replace("-", "") + "-" + pd.Series(range(len(s))).astype(str).str.zfill(7)
    return s


def lognorm(rng, median, n, sigma=.8):
    return median * np.exp(rng.normal(0, sigma, n))


# ---------------------------------------------------------------- lifecycle generation
def build_cases(s, cse, period, culture, analysts, aw, rng):
    s["sev_i"] = pd.Categorical(s.severity, categories=SEV, ordered=True).codes
    g = s.groupby("case_key")
    c = pd.DataFrame({"opened_at": g.created_at.min(), "alert_count": g.size(), "sev_i": g.sev_i.max(),
                      "grade": g.grade.first(),
                      "max_crit": g.criticality.max(), "any_cii": g.is_cii.max(), "category": g.category.first(),
                      "primary_asset": g.asset_id.first(), "guide_actions": g.actions.first()}).reset_index()
    c["guide_actions"] = c.guide_actions.fillna("")
    pnum = period.replace("-", "")
    c["case_id"] = f"{cse}-CAS-{pnum}-" + c.index.astype(str).str.zfill(6)
    c["priority"] = SEV[c.sev_i].astype(object)
    c["priority"] = c.priority.map(PRIO_OF_SEV)
    c["disposition"] = c.grade.map(DISP).fillna("undetermined")
    n = len(c)
    c["assignee_id"] = rng.choice(analysts, n, p=aw)
    c["assigned_group"] = np.where(c.priority.isin(["P1", "P2"]), rng.choice(["L2", "L3", "IR"], n, p=[.6, .3, .1]), "L1")
    c["sla_target_min"] = c.priority.map(SLA_MIN)
    c["reassignment_count"] = sample_reassign(rng, c.priority)
    c["reopen_count"] = sample_reopen(rng, c.priority)
    c["ack_min"] = [lognorm(rng, ACK_MEDIAN[p] * culture["speed"], 1)[0] for p in c.priority]
    c["ttr_min"] = [rng.choice(TTR_POOL[p]) * TTR_SCALE[p] * culture["speed"] for p in c.priority]
    c["ttr_min"] = np.maximum(c.ttr_min, c.ack_min + 2)
    c["acknowledged_at"] = c.opened_at + pd.to_timedelta(c.ack_min, unit="m")
    c["closed_at"] = c.opened_at + pd.to_timedelta(c.ttr_min, unit="m")
    c["n_inv"] = np.clip(sample_nev(rng, c.priority) - 3, 0, 6).astype(int)
    c.loc[c.priority.isin(["P1", "P2"]) & (c.n_inv == 0), "n_inv"] = 1
    # escalation
    pe = np.array([ESC_P.get((p, d), .01) for p, d in zip(c.priority, c.disposition)]) * culture["esc"]
    pe = np.where(c.any_cii.fillna(False) & (c.disposition == "true_positive"), np.minimum(pe + .3, 1), pe)
    c["escalate"] = rng.random(n) < pe
    c["root_cause_recorded"] = rng.random(n) < c.disposition.map(ROOT_CAUSE_P)
    # remediation: real GUIDE action labels where present, else generated for true positives
    gen = (c.disposition == "true_positive") & (rng.random(n) < .8)
    gen_act = rng.choice(["ContainAccount", "IsolateDevice", "BlockUrl", "ResetPassword", "QuarantineFile"], n)
    c["remediation_actions"] = np.where(c.guide_actions != "", c.guide_actions, np.where(gen, gen_act, ""))
    c["remediation_source"] = np.where(c.guide_actions != "", "guide", np.where(gen, "generated", ""))
    c["notes_mode"] = "normal"; c["actor_override"] = None; c["esc_ack_null"] = False; c["no_response"] = False
    return c


def finalize(c, s, cse, period, rng):
    """Turn case frame into the 5 operational tables."""
    pend = pd.Timestamp(period + "-01") + pd.offsets.MonthEnd(0) + pd.Timedelta(days=1)
    c["status"] = np.where(c.closed_at < pend, "closed", "in_progress")
    ev, esc = [], []
    for row in c.itertuples(index=False):
        actor = row.actor_override or row.assignee_id
        t0, t1 = row.acknowledged_at, min(row.closed_at, pend)
        span = max((t1 - t0).total_seconds(), 60)
        acts = [] if row.notes_mode == "skip_all" else ["acknowledge", "assign", "triage"]
        if row.notes_mode not in ("skip_all", "ack_only"):
            acts += list(rng.choice(INV_ACTIONS, row.n_inv, replace=True)) if row.notes_mode != "template" else ["triage"]
            if rng.random() < .9 or row.notes_mode == "template": acts.append("add_note")
        if row.notes_mode == "ack_only": acts = ["acknowledge"]
        respond = row.remediation_actions != "" and not row.no_response and row.notes_mode != "skip_all"
        if respond: acts += ["contain", "eradicate"] + (["recover"] if rng.random() < .6 else [])
        if row.status == "closed": acts.append("close")
        ts = np.sort(rng.random(len(acts))) * span
        if acts and acts[0] == "acknowledge": ts[0] = 0
        if acts and acts[-1] == "close": ts[-1] = span
        for i, (act, dt) in enumerate(zip(acts, ts)):
            note = None
            if act == "add_note":
                if row.notes_mode == "template": note = TEMPLATES[rng.integers(0, 3)]
                else: note = f"{rng.choice(N_VERB)} {row.category} alert on {row.primary_asset}: {rng.choice(N_FIND)}; {rng.choice(N_ACT)}."
            ev.append((row.case_id, i + 1, t0 + pd.Timedelta(seconds=float(dt)), "SOAR-AUTO" if row.notes_mode == "auto" and act != "add_note" else actor, act, note))
        if row.escalate:
            et = t0 + pd.Timedelta(seconds=float(span * rng.uniform(.05, .3)))
            if row.priority == "P1" and row.disposition == "true_positive" and row.any_cii is True and rng.random() < .35:
                to = rng.choice(["CERT_In", "NCIIPC"])
            else: to = rng.choice(["L2", "L3", "IR_team", "CISO", "vendor"], p=[.35, .25, .3, .05, .05])
            ack = None if row.esc_ack_null else et + pd.Timedelta(minutes=float(lognorm(rng, 15, 1)[0]))
            esc.append((row.case_id, et, "L1" if row.assigned_group == "L1" else "L2", to,
                        "cii_impact" if row.any_cii is True else rng.choice(["severity", "scope", "expertise"]), ack))
    ev = pd.DataFrame(ev, columns=["case_id", "seq", "ts", "actor_id", "action", "note_text"])
    ev["event_id"] = ev.case_id.str.replace("-CAS-", "-EVT-") + "-" + ev.seq.astype(str).str.zfill(2)
    ev["note_hash"] = ev.note_text.map(lambda x: h(x) if isinstance(x, str) else None)
    esc = pd.DataFrame(esc, columns=["case_id", "escalated_at", "from_tier", "to_party", "reason", "acknowledged_at"])
    esc["escalation_id"] = esc.case_id.str.replace("-CAS-", "-ESC-")
    closed = c[c.status == "closed"]
    disp = pd.DataFrame({"case_id": closed.case_id, "disposition": closed.disposition, "closed_at": closed.closed_at,
                         "closed_by": closed.actor_override.fillna(closed.assignee_id), "close_code": closed.disposition.map(CLOSE_CODE),
                         "root_cause_recorded": closed.root_cause_recorded, "remediation_actions": closed.remediation_actions.where(closed.remediation_actions != "", None),
                         "remediation_source": closed.remediation_source.where(closed.remediation_source != "", None)})
    if "close_code_override" in closed: disp["close_code"] = closed.close_code_override.fillna(disp.close_code)
    cases = c[["case_id", "opened_at", "priority", "assigned_group", "assignee_id", "alert_count", "sla_target_min",
               "status", "reassignment_count", "reopen_count"]].assign(cse_id=cse)
    m = c.set_index("case_key")
    s["case_id"] = s.case_key.map(m.case_id)
    s["acknowledged_at"] = np.maximum(s.case_key.map(m.acknowledged_at), s.created_at)   # an alert cannot be acked before it exists
    if "_uncased" in s:
        s.loc[s._uncased, ["case_id", "acknowledged_at"]] = None
    alerts = s.assign(cse_id=cse, mitre_techniques=s.mitre, detector_id=s.detector, alert_title=s.title)[
        ["alert_id", "cse_id", "case_id", "created_at", "detector_id", "alert_title", "category", "mitre_techniques",
         "severity", "asset_id", "source_control_id", "log_source", "acknowledged_at"]]
    return alerts, cases, ev[["event_id", "case_id", "seq", "ts", "actor_id", "action", "note_text", "note_hash"]], \
        esc[["escalation_id", "case_id", "escalated_at", "from_tier", "to_party", "reason", "acknowledged_at"]], disp


# ---------------------------------------------------------------- injections
class _Plan(dict):
    """Injection plan lookup: an injection missing from the plan (e.g. in a blind trial) is simply inactive."""
    def __missing__(self, key): return None

def inj_active(inj, cse, pi):
    if inj is None: return False
    return cse in inj.get("cse", []) and (inj.get("periods") == "all" or (pi + 1) in inj.get("periods", []))


def apply_alert_injections(s, cse, pi, period, inv, controls, rng, gt, state):
    I = _Plan({i["id"]: i for i in CFG["injections"]})
    if inj_active(I["INJ-SILENT"], cse, pi):
        if "silent" not in state:
            cand = inv[(inv.environment == "ot") & (inv.criticality == 4) & inv.declared_monitored & ~inv.asset_id.str.contains("-X")]
            state["silent"] = list(cand.sample(frac=I["INJ-SILENT"].get("strength", .4), random_state=1).asset_id)
        s = s[~s.asset_id.isin(state["silent"])]
        gt += [("INJ-SILENT", cse, period, "asset", x) for x in state["silent"]]
    if inj_active(I["INJ-NOTACTIC"], cse, pi):
        s = s[~s.category.isin(["LateralMovement", "Exfiltration"])]
        gt.append(("INJ-NOTACTIC", cse, period, "entity", cse))
    if inj_active(I["INJ-DROP"], cse, pi):
        p0 = pd.Timestamp(period + "-01"); keep = rng.random(len(s)) > I["INJ-DROP"].get("strength", .7)
        for d in rng.choice(range(0, 27), 3, replace=False):
            keep &= ~((s.created_at >= p0 + pd.Timedelta(days=int(d))) & (s.created_at < p0 + pd.Timedelta(days=int(d) + 2))).to_numpy()
        s = s[keep]; gt.append(("INJ-DROP", cse, period, "entity", cse))
    if inj_active(I["INJ-DEADCTRL"], cse, pi):
        ctl = f"{cse}-CT-NDR" if (controls.control_type == "ndr").any() else f"{cse}-CT-IDS_IPS"
        state.setdefault("deadctl", ctl)
        s = s.copy(); s["_uncased"] = (s.source_control_id == ctl) & (rng.random(len(s)) < I["INJ-DEADCTRL"].get("strength", .8))
        gt.append(("INJ-DEADCTRL", cse, period, "control", ctl))
    if inj_active(I["INJ-REPEAT"], cse, pi) and "repeat_tpl" in state:
        if "repeat" not in state:
            srv = inv[inv.asset_type.isin(["server", "database"]) & (inv.criticality >= 2) & ~inv.asset_id.str.contains("-X")]
            state["repeat"] = list(srv.sample(5, random_state=2).asset_id)
        p0 = pd.Timestamp(period + "-01"); new = []
        for j, asset in enumerate(state["repeat"]):
            for wk in range(4):
                r = dict(state["repeat_tpl"]); r.update(asset_id=asset, created_at=p0 + pd.Timedelta(days=7 * wk + j, hours=10),
                                                         case_key=f"R{j}{wk}{pi}", grade="TruePositive", actions=None)
                new.append(r)
        new = pd.DataFrame(new); new["criticality"] = new.asset_id.map(inv.set_index("asset_id").criticality)
        s = pd.concat([s, new], ignore_index=True)
        s.loc[s.case_key.str.startswith("R"), "alert_id"] = [f"{cse}-ALT-{period.replace('-', '')}-R{k:04d}" for k in range((s.case_key.str.startswith("R")).sum())]
        gt += [("INJ-REPEAT", cse, period, "asset", x) for x in state["repeat"]]
    if "_uncased" in s: s["_uncased"] = s._uncased.fillna(False).astype(bool)
    return s


def apply_case_injections(c, cse, pi, period, rng, gt, state):
    I = _Plan({i["id"]: i for i in CFG["injections"]})
    pend = pd.Timestamp(period + "-01") + pd.offsets.MonthEnd(0)
    if "_uncased_keys" in state:   # DEADCTRL: cases whose every alert was un-cased disappear
        c = c[~c.case_key.isin(state.pop("_uncased_keys"))].copy()
    if inj_active(I["INJ-FASTCLOSE"], cse, pi):
        m = c.priority.isin(["P1", "P2"]) & (rng.random(len(c)) < I["INJ-FASTCLOSE"].get("strength", .3))
        c.loc[m, "ttr_min"] = rng.uniform(1, 4, m.sum()); c.loc[m, "ack_min"] = 0.5
        c.loc[m, "n_inv"] = 0
        late = ~m & (c.ttr_min > c.sla_target_min) & (rng.random(len(c)) < .6)   # SLA gaming: pull breaches just under target
        c.loc[late, "ttr_min"] = c.loc[late, "sla_target_min"] * rng.uniform(.9, .99, late.sum())
        gt += [("INJ-FASTCLOSE", cse, period, "case", x) for x in c.loc[m, "case_id"]]
        gt.append(("INJ-FASTCLOSE", cse, period, "entity", cse))
    if inj_active(I["INJ-NOESC"], cse, pi):
        m = (c.priority.eq("P1") | c.any_cii.fillna(False)) & c.disposition.isin(["true_positive", "undetermined"]) & c.escalate
        if "strength" in I["INJ-NOESC"]: m &= rng.random(len(c)) < I["INJ-NOESC"]["strength"]   # partial suppression (trials only)
        c.loc[m, "escalate"] = False
        gt += [("INJ-NOESC", cse, period, "case", x) for x in c.loc[m, "case_id"]]
        gt.append(("INJ-NOESC", cse, period, "entity", cse))
    if inj_active(I["INJ-TEMPLATE"], cse, pi):
        an = state["tpl_analyst"]
        m = c.assignee_id == an
        c.loc[m, "notes_mode"] = "template"
        gt.append(("INJ-TEMPLATE", cse, period, "analyst", an))
    if inj_active(I["INJ-BULK"], cse, pi):
        an = c.assignee_id.value_counts().index[1]
        t = pend - pd.Timedelta(hours=3)
        m = c.index.isin(c[c.priority.isin(["P3", "P4"]) & (c.opened_at < t - pd.Timedelta(hours=1))].sample(60, random_state=3).index)
        c.loc[m, "ttr_min"] = (t - c.loc[m, "opened_at"]).dt.total_seconds() / 60 + rng.uniform(0, 5, m.sum())
        c.loc[m, ["disposition", "actor_override", "root_cause_recorded"]] = ["false_positive", an, False]
        c.loc[m, ["remediation_actions", "remediation_source"]] = ""
        c.loc[m, "notes_mode"] = "ack_only"
        gt.append(("INJ-BULK", cse, period, "analyst", an))
        gt += [("INJ-BULK", cse, period, "case", x) for x in c.loc[m, "case_id"]]
    if inj_active(I["INJ-ESCNORESP"], cse, pi):
        m = c.escalate & (rng.random(len(c)) < I["INJ-ESCNORESP"].get("strength", .4))
        c.loc[m, ["esc_ack_null", "no_response"]] = True
        gt += [("INJ-ESCNORESP", cse, period, "case", x) for x in c.loc[m, "case_id"]]
    if inj_active(I["INJ-REPEAT"], cse, pi):
        m = c.case_key.str.startswith("R")
        c.loc[m, ["disposition", "root_cause_recorded", "escalate"]] = ["true_positive", False, False]
        c.loc[m, ["remediation_actions", "remediation_source"]] = ""
    if inj_active(I["DECOY-FASTAUTO"], cse, pi):   # healthy automation: fast but fully evidenced
        m = c.priority.isin(["P2", "P3"]) & c.disposition.isin(["benign_positive", "false_positive", "true_positive"]) & (rng.random(len(c)) < .08)
        c.loc[m, "ttr_min"] = rng.uniform(1, 3, m.sum()); c.loc[m, "ack_min"] = 0.1
        c.loc[m, "n_inv"] = 3; c.loc[m, "notes_mode"] = "auto"
        tp = m & c.disposition.eq("true_positive")
        c.loc[tp & c.remediation_actions.eq(""), ["remediation_actions", "remediation_source"]] = ["IsolateDevice", "generated"]
        gt += [("DECOY-FASTAUTO", cse, period, "case", x) for x in c.loc[m, "case_id"]]
    c["acknowledged_at"] = c.opened_at + pd.to_timedelta(c.ack_min, unit="m")
    c["closed_at"] = c.opened_at + pd.to_timedelta(c.ttr_min, unit="m")
    return c


# ---------------------------------------------------------------- profile (self-declared KPIs)
def profile(cse, period, alerts, cases, esc, disp, inv, culture, rng, gt, pi):
    r = ROSTER[cse]
    a_ack = (alerts.acknowledged_at - alerts.created_at).dt.total_seconds().div(60)
    d = disp.merge(cases[["case_id", "opened_at", "priority", "sla_target_min"]], on="case_id")
    ttc = (d.closed_at - d.opened_at).dt.total_seconds() / 60
    hi = cases.priority.isin(["P1", "P2"]).sum()
    crit_assets = inv[(inv.criticality >= 3) & inv.declared_monitored]
    obs = dict(mttd=float(a_ack.median()), mttr=float(ttc.median()), esc=float(len(esc) / max(hi, 1)),
               sla=float((ttc <= d.sla_target_min).mean()), cov=float(crit_assets.asset_id.isin(alerts.asset_id).mean()))
    rep = {k: v * rng.uniform(.9, 1.1) for k, v in obs.items()}
    rep["mttr"] = obs["mttr"] * rng.uniform(.8, 1.0)                    # mild, normal optimism
    rep["cov"] = min(.99, obs["cov"] * rng.uniform(1.0, 1.15))           # everyone over-states coverage a bit
    I = _Plan({i["id"]: i for i in CFG["injections"]})
    if inj_active(I["INJ-KPI-LIE"], cse, pi):
        k = I["INJ-KPI-LIE"].get("strength", 1.0)                       # 1.0 = the documented lie; smaller = subtler
        rep["mttr"] = obs["mttr"] * (1 - .6 * k); rep["cov"] = min(.99, obs["cov"] + (.98 - obs["cov"]) * k)
        rep["sla"] = min(.99, obs["sla"] + .2 * k)
        gt.append(("INJ-KPI-LIE", cse, period, "entity", cse))
    return pd.DataFrame([dict(cse_id=cse, period=period, sector=r["sector"], size_band=None,
                              soc_model=["in_house", "mssp", "hybrid"][int(r["guide_org"]) % 3], analyst_headcount=culture["headcount"],
                              ot_environment=r["ot_environment"], reported_mttd_min=round(rep["mttd"], 1),
                              reported_mttr_min=round(rep["mttr"], 1), reported_escalation_rate=round(min(rep["esc"], 1), 3),
                              reported_sla_compliance=round(min(rep["sla"], 1), 3), reported_coverage_pct=round(rep["cov"], 3))])


# ---------------------------------------------------------------- driver
def build(cse, force=False, only=None):
    wrng = np.random.default_rng(int(h(cse), 16) % 2**32)
    a, inv, controls, culture, analysts, aw = build_world(cse, wrng)
    state = {"tpl_analyst": analysts[int(np.argmax(aw))]}
    edr = a[a.source_control_id.str.endswith("EDR")]
    if len(edr): state["repeat_tpl"] = edr[edr.detector == edr.detector.mode().iat[0]].iloc[0].to_dict()
    GT.mkdir(parents=True, exist_ok=True)
    for pi, period in enumerate(PERIODS):
        if only and period not in only: continue            # --periods=...: rebuild just these (resume on small machines)
        if (SUB / cse / period / "cse_profile.csv.gz").exists() and not force:
            print(cse, period, "exists, skip"); continue
        rng = np.random.default_rng(int(h(cse + period), 16) % 2**32); gt = []
        s = sample_period(a, period, cse[3:5] + "K", rng)
        s["alert_id"] = s.alert_id.str.replace("XXX-ALT", f"{cse}-ALT", regex=False)
        s = apply_alert_injections(s, cse, pi, period, inv, controls, rng, gt, state)
        if "_uncased" in s:
            alive = s[~s._uncased].case_key.unique()
            state["_uncased_keys"] = set(s.case_key) - set(alive)
        c = build_cases(s, cse, period, culture, analysts, aw, rng)
        c = apply_case_injections(c, cse, pi, period, rng, gt, state)
        alerts, cases, ev, esc, disp = finalize(c, s, cse, period, rng)
        prof = profile(cse, period, alerts, cases, esc, disp, inv, culture, rng, gt, pi)
        out = SUB / cse / period; out.mkdir(parents=True, exist_ok=True)
        for name, df in [("alerts", alerts), ("cases", cases), ("investigation_events", ev), ("escalations", esc),
                         ("dispositions", disp), ("assets", inv), ("controls", controls), ("cse_profile", prof)]:
            df.to_csv(out / f"{name}.csv.gz", index=False, compression=GZ)
        g = pd.DataFrame(gt, columns=["injection_id", "cse_id", "period", "target_type", "target_id"]).drop_duplicates()
        g["expected_signals"] = g.injection_id.map({i["id"]: "|".join(i["expect"]) for i in CFG["injections"]})
        g.to_csv(GT / f"gt_{cse}_{period}.csv", index=False)
        print(cse, period, f"alerts={len(alerts)} cases={len(cases)} events={len(ev)} esc={len(esc)} injected_targets={len(g)}", flush=True)


def fill_size_bands():
    """size_band = tercile of inventory size across all built CSEs (schema: derived)."""
    sizes = {c: len(pd.read_csv(SUB / c / PERIODS[0] / "assets.csv.gz", usecols=["asset_id"])) for c in ROSTER if (SUB / c / PERIODS[-1] / "cse_profile.csv.gz").exists()}
    if len(sizes) < len(ROSTER): return
    q = pd.Series(sizes).rank(pct=True)
    for c, r in q.items():
        band = "S" if r <= 1 / 3 else ("M" if r <= 2 / 3 else "L")
        for p in PERIODS:
            f = SUB / c / p / "cse_profile.csv.gz"; df = pd.read_csv(f)
            if (df["size_band"] == band).all(): continue
            df["size_band"] = band; df.to_csv(f, index=False, compression=GZ)
    print("size bands:", {c: ("S" if r <= 1/3 else "M" if r <= 2/3 else "L") for c, r in q.items()})


if __name__ == "__main__":
    # usage: build_corpus.py [CSE ...] [--force] [--periods=2026-07,2026-08] [--partial]   build (resumable)
    #        build_corpus.py --finalize                                                    size bands, ground truth, signatures
    args = [x for x in sys.argv[1:] if not x.startswith("--")]
    if "--finalize" not in sys.argv:
        for cse in args or list(ROSTER):
            only = next((a.split("=", 1)[1].split(",") for a in sys.argv[1:] if a.startswith("--periods=")), None)
            build(cse, force="--force" in sys.argv, only=only)
        if "--partial" in sys.argv: sys.exit(0)            # small machines: build in pieces, then run --finalize
    fill_size_bands()
    gts = sorted(GT.glob("gt_*.csv"))
    if gts: pd.concat([pd.read_csv(f) for f in gts]).to_csv(GT / "injections.csv", index=False)
    # every pseudo-CSE signs its own submissions, as a real entity would with `python -m cyberlens.exporter pack`
    if _OUT: sys.exit(0)                                   # trial corpora are not signed (and must not touch the real keys)
    from cyberlens.exporter import sign_corpus
    print("signed submissions:", sign_corpus(SUB, ROOT / "data/keys", ROOT / "config/trust"))
