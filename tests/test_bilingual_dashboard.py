"""
Regression test for the bilingual (EN/AR) report-language toggle in frontend/ai_dashboard.py.

Bug fixed: render_ai_dashboard() used to mint each tab's st.radio widget key via an ever-incrementing
counter (_uid()), so the widget's identity changed on EVERY script rerun. Streamlit then treated it as a
brand-new widget each time, silently dropping whatever the user had just clicked and resetting the choice
back to English - both within a single tab across reruns, and across the app's different scanner tabs.

The fix gives each tab's radio a STABLE key (derived from the `key=` argument passed to
render_ai_dashboard), re-syncs that widget's value from the single shared `st.session_state["cg_lang"]`
on every render, and writes any direct interaction back into that shared key via an on_change callback.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

FIXTURE_APP = '''
import sys
sys.path.insert(0, {root!r})
from frontend.ai_dashboard import render_ai_dashboard

AI = {{
    "summary": "Test summary", "summary_ar": "\\u0645\\u0644\\u062e\\u0635 \\u0627\\u0644\\u0627\\u062e\\u062a\\u0628\\u0627\\u0631",
    "dashboard": {{"risk_score": 42, "posture_scores": {{"Auth": 50, "Transport": 50, "Injection": 50, "Supply-Chain": 50, "Exposure": 50}},
                  "attack_chain_nodes": [], "attack_chain_edges": [], "attacker_persona_simulation": "",
                  "attacker_persona_simulation_ar": "", "architectural_hardening": [], "novel_findings": []}},
    "meta": {{"provider": "offline", "model": "template"}}, "confidence": "medium",
}}

# Mirrors frontend/app.py: several scanner tabs each call render_ai_dashboard with their own `key`.
render_ai_dashboard(AI, "summary", key="tab_healer", scanner_name="Healer")
render_ai_dashboard(AI, "summary", key="tab_openapi", scanner_name="OpenAPI")
render_ai_dashboard(AI, "summary", key="tab_osv", scanner_name="OSV")
'''


def _make_app(tmp_path: Path) -> Path:
    p = tmp_path / "lang_toggle_app.py"
    p.write_text(FIXTURE_APP.format(root=str(ROOT)))
    return p


def test_language_toggle_is_one_shared_radio_per_tab(tmp_path):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(_make_app(tmp_path)), default_timeout=60).run()
    assert not at.exception
    radios = [r for r in at.radio if r.label == "Report language / لغة التقرير"]
    assert len(radios) == 3
    assert all(r.value == "\U0001F1FA\U0001F1F8 English Report" for r in radios)
    assert at.session_state["cg_lang"] == "en"


def test_switching_one_tab_to_arabic_propagates_to_every_other_tab(tmp_path):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(_make_app(tmp_path)), default_timeout=60).run()
    radios = [r for r in at.radio if r.label == "Report language / لغة التقرير"]
    radios[0].set_value("\U0001F1F8\U0001F1E6 التقرير العربي").run()
    assert at.session_state["cg_lang"] == "ar"
    radios_after = [r for r in at.radio if r.label == "Report language / لغة التقرير"]
    # Every tab's own radio - not just the one the user clicked - must now show Arabic.
    assert all(r.value == "\U0001F1F8\U0001F1E6 التقرير العربي" for r in radios_after)


def test_arabic_selection_survives_an_unrelated_rerun(tmp_path):
    """The exact regression: before the fix, every script rerun minted a brand-new widget identity,
    so the choice silently reverted to English on the very next rerun even with no further user action."""
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(_make_app(tmp_path)), default_timeout=60).run()
    radios = [r for r in at.radio if r.label == "Report language / لغة التقرير"]
    radios[0].set_value("\U0001F1F8\U0001F1E6 التقرير العربي").run()
    at.run()  # an unrelated rerun, nobody touches the toggle again
    assert at.session_state["cg_lang"] == "ar"
    radios_after = [r for r in at.radio if r.label == "Report language / لغة التقرير"]
    assert all(r.value == "\U0001F1F8\U0001F1E6 التقرير العربي" for r in radios_after)
