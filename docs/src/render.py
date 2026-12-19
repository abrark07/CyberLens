"""Render the submission documents in docs/src/*.html to PDF (needs: pip install playwright; playwright install chromium).

Numbers from the blind trials (docs/blind_trial.json) are filled in at render time so the PDFs never drift from the results.
usage:  python docs/src/render.py
"""
import base64, json, pathlib, re, sys
from playwright.sync_api import sync_playwright

DOCS = pathlib.Path(__file__).resolve().parents[1]


def blind_tokens() -> dict:
    f = DOCS / "blind_trial.json"
    if not f.exists(): return {"{{BLIND_SUMMARY}}": "see docs/BLIND_TRIAL.md.", "{{NULL_SUMMARY}}": "", "{{BLIND_SLIDE}}": "", "{{NULL_SLIDE}}": ""}
    S = json.loads(f.read_text())["summary"]
    bs = S["by_strength"]
    mid = sum(bs[k]["found"] for k in bs if not k.startswith("weak")); mid_n = sum(bs[k]["planted"] for k in bs if not k.startswith("weak"))
    weak = bs.get("weak (bottom third of range)", {"found": 0, "planted": 0})
    core = (f"{S['trials']} random plans put each weakness type in an entity it was never developed against, at a random strength, "
            f"with thresholds frozen. {S['found']} of {S['planted']} planted weaknesses reached a review queue: {mid} of the {mid_n} "
            f"not drawn from the weakest third, {weak['found']} of the {weak['planted']} that were. Entity-ranking AUC "
            f"{S['auc_min']:.2f}–{S['auc_max']:.2f} (median {S['auc_median']:.2f}).")
    out = {"{{BLIND_SUMMARY}}": core, "{{BLIND_SLIDE}}": core, "{{NULL_SUMMARY}}": "", "{{NULL_SLIDE}}": ""}
    if S.get("null_entity_periods"):
        out["{{NULL_SUMMARY}}"] = (f"{S['null_corroborated_entity_findings']} corroborated entity-level findings in {S['null_entity_periods']} entity-months"
                                   + (f", i.e. {S['null_episodes']} episodes in {S['null_entities_affected']} of 12 entities: persistent differences between real organisations, for an examiner to judge." if S.get("null_episodes") else ", an upper bound on false alarms."))
        out["{{NULL_SLIDE}}"] = (f"The same real data with nothing planted gives {S['null_corroborated_entity_findings']} corroborated "
                                 f"entity findings in {S['null_entity_periods']} entity-months: the upper bound on false alarms"
                                 + (f" ({S['null_episodes']} episodes in {S['null_entities_affected']} of 12 entities; each is a persistent difference between real organisations, for an examiner to judge)." if S.get("null_episodes") else "."))
    return out


def main():
    tokens = blind_tokens()
    with sync_playwright() as p:
        b = p.chromium.launch()
        for src in sorted((DOCS / "src").glob("*.html")):
            html = src.read_text()
            for k, v in tokens.items(): html = html.replace(k, v)
            html = re.sub(r'src="(screenshots/[^"]+)"', lambda m: 'src="data:image/png;base64,' + base64.b64encode((DOCS / m.group(1)).read_bytes()).decode() + '"', html)
            pg = b.new_page()
            pg.set_content(html, wait_until="load")
            out = DOCS / {"architecture": "CyberLens_Architecture.pdf", "slides": "CyberLens_Slides.pdf"}.get(src.stem, src.stem + ".pdf")
            pg.pdf(path=str(out), prefer_css_page_size=True, print_background=True)
            print("wrote", out.relative_to(DOCS.parent))
        b.close()


if __name__ == "__main__":
    sys.exit(main())
