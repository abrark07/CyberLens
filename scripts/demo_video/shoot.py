"""Captures one 1920x1080 frame per demo scene from the running app, with a caption bar. Used by make_video.sh."""
import asyncio, json, sys, urllib.request
from playwright.async_api import async_playwright

B = "http://localhost:8000"
OUT = sys.argv[1]
CAP = """(([step, text]) => {
  document.getElementById('cl-cap')?.remove();
  const d = document.createElement('div'); d.id = 'cl-cap';
  d.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:99999;background:rgba(14,22,33,.92);color:#fff;padding:22px 48px 26px;font:500 30px/1.35 "Public Sans",Arial,sans-serif;display:flex;gap:28px;align-items:baseline';
  d.innerHTML = '<span style="font-size:20px;letter-spacing:.12em;color:#9fc3ea;white-space:nowrap;font-weight:700">' + step + '</span><span>' + text + '</span>';
  document.body.appendChild(d);
})"""

CARD = """<html><body style="margin:0;width:1920px;height:1080px;background:#0e1621;color:#fff;font-family:Georgia,serif;display:flex;flex-direction:column;justify-content:center;padding:0 160px;box-sizing:border-box">
<div style="font:700 26px Arial,sans-serif;letter-spacing:.16em;color:#9fc3ea">{kicker}</div>
<div style="font-size:92px;font-weight:600;margin:22px 0 26px">{title}</div>
<div style="font:400 40px/1.4 Arial,sans-serif;color:#d8e2ee;max-width:1500px">{body}</div></body></html>"""

def find_id(cse, period, capability):
    """Finding ids are assigned per run, so look the demo finding up instead of hard-coding it."""
    u = f"{B}/api/findings?cse={cse}&period={period}&level=entity&capability={capability}&status=corroborated&limit=1"
    return json.load(urllib.request.urlopen(u))["items"][0]["finding_id"]


FID = find_id("CSE03", "2026-09", "GOV")

SCENES = [
    ("card", dict(kicker="SIH26157 · NTRO / NCIIPC · TEAM KERNEL CREW", title="CyberLens",
                  body="Supervisory analytics for SOC assessment.<br>An anomaly is not a finding: a concern is raised only when independent evidence agrees.")),
    ("/", None, "OVERVIEW", "12 critical-sector entities, 6 months, 854,000 real alerts. Where should supervisors look first?"),
    ("/queues?queue=alert_sample", None, "REVIEW QUEUES", "Prioritised work for examiners: entities, controls, processes and case samples, each backed by evidence."),
    ("/entities/CSE03?period=2026-09", None, "ENTITY", "CSE03 closed 595 cases in the last 10% before the SLA deadline and 28 just after: 21 times the peer rate. It reports a 56-minute MTTR; its records show 139."),
    (f"/findings/{FID}", None, "FINDING", "Corroborated by four independent kinds of evidence: timing, claims against records, peer comparison and persistence. Every factor of the priority score is shown."),
    (f"/findings/{FID}", "What would change this finding", "EXPLAIN", "Which evidence carries the finding, and the record that would clear it. Rule-based, never generated."),
    ("/cases/CSE03-CAS-202609-000189", None, "DRILL-DOWN", "Down to a case: a critical alert closed in under three minutes, with one investigative step and no response on record."),
    ("/entities/CSE11?period=2026-09", "Reported", "CLAIMS VS RECORDS", "CSE11 reports a 2.1 h close time and 88% SLA compliance. Its own records show 5.3 h and 68%."),
    ("/validation", "Detection by weakness", "DECOY", "6,482 healthy automated cases look suspicious to any single signal. CyberLens reports none and routes all to an examiner."),
    ("/sampling", None, "BLIND SPOTS", "A random sample of what CyberLens did NOT flag. 58 clean cases prove under 5% are affected, at 95% confidence."),
    (f"/api/findings/{FID}/pack?examiner=Demo", None, "EVIDENCE PACK", "One printable page per finding, with source-file hashes and its place in the audit chain."),
    ("/validation", "What triangulation adds", "VALIDATION", "97.7% of sampled cases are real weaknesses (random: 1.7%). Without triangulation, the same signals reach 30%."),
    ("/pipeline", None, "OFFLINE PIPELINE", "Signed submissions in, analysis on one machine, every run and decision in a hash-chained audit log."),
    ("card", dict(kicker="CYBERLENS", title="Find it. Prove it. Prioritise it.",
                  body="Offline · explainable · validated, including blind trials<br>github.com/abrark07/CyberLens")),
]


async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        pg = await b.new_page(viewport={"width": 1920, "height": 1080})
        for i, sc in enumerate(SCENES):
            if sc[0] == "card":
                await pg.set_content(CARD.format(**sc[1]))
            else:
                url, anchor, step, text = sc
                await pg.goto(B + url); await pg.wait_for_timeout(3500)
                if anchor:
                    await pg.evaluate("""(t) => { const el = [...document.querySelectorAll('h2,h3,th,div')].find(e => e.textContent.trim().startsWith(t));
                                         if (el) { el.scrollIntoView({block:'start'}); window.scrollBy(0, -90); } }""", anchor)
                    await pg.wait_for_timeout(600)
                await pg.evaluate(CAP, [step, text])
            await pg.screenshot(path=f"{OUT}/s{i:02d}.jpg", type="jpeg", quality=92)
            print("shot", i)
        await b.close()

asyncio.run(main())
