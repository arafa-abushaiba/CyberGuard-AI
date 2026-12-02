"""
Shared AI-first Executive Dashboard renderer for every CyberGuard AI scanner tab.

Every backend scanner (healer.py, frontend_scanner.py, binary_rea_scanner.py, project_audit.py,
web_auditor.py / openapi_auditor.py, osv_scanner.py) now returns a "dashboard" sub-object with:
    risk_score (0-100), posture_scores (5-axis dict), attack_chain_nodes/edges,
    attacker_persona_simulation, architectural_hardening, novel_findings

This module renders that into one consistent, executive-grade block: an interactive Plotly risk
gauge, a 5-axis security-posture radar, a severity/KEV donut, a Graphviz kill-chain diagram, the
attacker-persona narrative, ready-to-apply hardening patches and novel AI-discovered findings -
ALWAYS rendered first, above the raw technical telemetry (which callers put in a collapsed expander).
"""
from __future__ import annotations

import itertools
from datetime import datetime, timezone
from typing import Any, Optional

import plotly.graph_objects as go
import streamlit as st

POSTURE_AXES = ["Auth", "Transport", "Injection", "Supply-Chain", "Exposure"]
SEV_COLORS = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#38bdf8", "UNKNOWN": "#64748b"}
_counter = itertools.count()

LANG_STATE_KEY = "cg_lang"   # shared across every tab so the choice persists platform-wide


def _uid(prefix: str) -> str:
    return f"{prefix}-{next(_counter)}"


def _current_lang() -> str:
    return st.session_state.get(LANG_STATE_KEY, "en")


def _t(d: dict[str, Any], base_key: str, lang: str) -> Any:
    """Fetch base_key (or its base_key_ar sibling when lang=='ar' and non-empty), falling back to
    the English value when no AI-generated Arabic translation exists (e.g. offline mode)."""
    if lang == "ar":
        v = (d or {}).get(f"{base_key}_ar")
        if v not in (None, "", []):
            return v
    return (d or {}).get(base_key)


def _rtl_div(html_inner: str, lang: str, *, extra_style: str = "") -> str:
    if lang == "ar":
        return f'<div dir="rtl" style="text-align:right;{extra_style}">{html_inner}</div>'
    return f'<div style="{extra_style}">{html_inner}</div>'


# --------------------------------------------------------------------------- Plotly widgets
def risk_gauge_fig(score: int, title: str = "Threat Risk Score") -> go.Figure:
    score = max(0, min(100, int(score or 0)))
    color = "#ef4444" if score >= 70 else "#f97316" if score >= 40 else "#22c55e"
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        title={"text": title, "font": {"size": 16, "color": "#cbd5e1"}},
        number={"font": {"size": 40, "color": color}, "suffix": " / 100"},
        gauge={
            "axis": {"range": [0, 100], "tickcolor": "#64748b", "tickfont": {"color": "#94a3b8"}},
            "bar": {"color": color, "thickness": 0.28},
            "bgcolor": "rgba(0,0,0,0)",
            "borderwidth": 0,
            "steps": [
                {"range": [0, 40], "color": "rgba(34,197,94,0.18)"},
                {"range": [40, 70], "color": "rgba(249,115,22,0.18)"},
                {"range": [70, 100], "color": "rgba(239,68,68,0.18)"},
            ],
            "threshold": {"line": {"color": color, "width": 3}, "thickness": 0.9, "value": score},
        },
    ))
    fig.update_layout(height=240, margin=dict(l=20, r=20, t=50, b=10), paper_bgcolor="rgba(0,0,0,0)", font={"color": "#e2e8f0"})
    return fig


def posture_radar_fig(posture: dict[str, int], title: str = "Security Posture") -> go.Figure:
    axes = POSTURE_AXES
    vals = [max(0, min(100, int(posture.get(a, 50) or 0))) for a in axes]
    fig = go.Figure()
    fig.add_trace(go.Scatterpolar(r=vals + [vals[0]], theta=axes + [axes[0]], fill="toself",
                                   fillcolor="rgba(56,189,248,0.25)", line=dict(color="#38bdf8", width=2), name="Posture"))
    fig.update_layout(
        polar=dict(bgcolor="rgba(0,0,0,0)", radialaxis=dict(visible=True, range=[0, 100], tickfont={"size": 9, "color": "#64748b"}, gridcolor="rgba(148,163,184,0.25)"),
                   angularaxis=dict(tickfont={"size": 11, "color": "#cbd5e1"}, gridcolor="rgba(148,163,184,0.25)")),
        showlegend=False, height=240, margin=dict(l=40, r=40, t=50, b=20),
        paper_bgcolor="rgba(0,0,0,0)", font={"color": "#e2e8f0"}, title={"text": title, "font": {"size": 16, "color": "#cbd5e1"}})
    return fig


def severity_donut_fig(severity_counts: dict[str, int], kev_count: int = 0, title: str = "Severity Breakdown") -> Optional[go.Figure]:
    counts = {k: v for k, v in (severity_counts or {}).items() if v}
    if not counts and not kev_count:
        return None
    labels = list(counts.keys()) + (["CISA KEV (active)"] if kev_count else [])
    values = list(counts.values()) + ([kev_count] if kev_count else [])
    colors = [SEV_COLORS.get(k, "#64748b") for k in counts] + (["#dc2626"] if kev_count else [])
    fig = go.Figure(go.Pie(labels=labels, values=values, hole=0.55, marker=dict(colors=colors, line=dict(color="#0f172a", width=2)),
                           textinfo="label+value", textfont={"color": "#e2e8f0", "size": 11}))
    fig.update_layout(height=240, margin=dict(l=10, r=10, t=50, b=10), showlegend=False,
                      paper_bgcolor="rgba(0,0,0,0)", font={"color": "#e2e8f0"}, title={"text": title, "font": {"size": 16, "color": "#cbd5e1"}})
    return fig


def attack_chain_dot(nodes: list[str], edges: list[list[str]]) -> str:
    def esc(s: str) -> str:
        return s.replace('"', "'")[:70]
    lines = ['digraph G {', 'rankdir=LR;', 'bgcolor="transparent";',
             'node [shape=box, style="rounded,filled", fillcolor="#1e293b", fontcolor="#e2e8f0", color="#f97316", fontname="Helvetica", fontsize=11, margin=0.18];',
             'edge [color="#f97316", penwidth=1.6, arrowsize=0.8, fontcolor="#94a3b8", fontsize=9];']
    for i, n in enumerate(nodes):
        lines.append(f'n{i} [label="{esc(n)}"];')
    name_to_idx = {n: i for i, n in enumerate(nodes)}
    for a, b in edges:
        if a in name_to_idx and b in name_to_idx:
            lines.append(f'n{name_to_idx[a]} -> n{name_to_idx[b]};')
    if len(nodes) >= 2 and not edges:
        for i in range(len(nodes) - 1):
            lines.append(f'n{i} -> n{i + 1};')
    lines.append("}")
    return "\n".join(lines)


def _on_lang_change(widget_key: str, labels: list[str], codes: list[str]) -> None:
    """on_change callback: writes whatever the user just picked in THIS tab's radio straight back into
    the single shared LANG_STATE_KEY, which every other tab re-syncs from on its next render."""
    st.session_state[LANG_STATE_KEY] = codes[labels.index(st.session_state[widget_key])]


def _language_toggle(key: str) -> str:
    """Segmented EN/AR toggle, backed by ONE shared session_state key (LANG_STATE_KEY) so the choice
    follows the user across every tab/scanner and switches instantly with no re-scan - it never resets
    back to English on a rerun or when switching tabs.

    Each tab needs its OWN Streamlit widget (same key used twice in one script run raises
    DuplicateWidgetID), so this uses a STABLE per-tab key derived from `key` - never a key that changes
    on every rerun (that would make Streamlit treat the widget as brand new every time and silently
    drop whatever the user just clicked, which was the actual cause of the toggle resetting). On every
    render this tab's widget state is first re-synced FROM the shared LANG_STATE_KEY (so a language
    switch made in a different tab is reflected here immediately), and the on_change callback above
    writes any direct interaction with THIS widget straight back into the shared key.
    """
    st.session_state.setdefault(LANG_STATE_KEY, "en")
    labels = ["🇺🇸 English Report", "🇸🇦 التقرير العربي"]
    codes = ["en", "ar"]
    widget_key = f"{key}-langtoggle"
    st.session_state[widget_key] = labels[codes.index(st.session_state[LANG_STATE_KEY])]
    st.radio("Report language / لغة التقرير", labels, horizontal=True, key=widget_key,
             label_visibility="collapsed", on_change=_on_lang_change, args=(widget_key, labels, codes))
    return st.session_state[LANG_STATE_KEY]


def _pdf_download_buttons(ai: dict[str, Any], *, key: str, scanner_name: str, target: str = "") -> None:
    try:
        from backend.pdf_report import build_report_pdf
    except Exception:
        return   # reportlab / fonts not available in this environment - silently skip, UI still works
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    c1, c2 = st.columns(2)
    with c1:
        try:
            pdf_en = build_report_pdf(ai, "en", scanner_name=scanner_name, target=target, generated_at=generated_at)
            st.download_button("📄 Download English PDF", pdf_en, file_name=f"cyberguard_{key}_en.pdf",
                               mime="application/pdf", key=_uid(f"{key}-pdf-en"))
        except Exception as exc:
            st.caption(f"English PDF unavailable: {exc}")
    with c2:
        try:
            pdf_ar = build_report_pdf(ai, "ar", scanner_name=scanner_name, target=target, generated_at=generated_at)
            st.download_button("📄 تحميل التقرير العربي PDF", pdf_ar, file_name=f"cyberguard_{key}_ar.pdf",
                               mime="application/pdf", key=_uid(f"{key}-pdf-ar"))
        except Exception as exc:
            st.caption(f"Arabic PDF unavailable: {exc}")


# --------------------------------------------------------------------------- top-level renderer
def render_ai_dashboard(ai: dict[str, Any], headline: "str | list[str]", *, sections: Optional[list[tuple[str, str]]] = None,
                        severity_counts: Optional[dict[str, int]] = None, key: str = "ai",
                        scanner_name: Optional[str] = None, target: str = "") -> None:
    """Render the AI-first executive dashboard block. Call this BEFORE any raw/routine rendering,
    then put the raw tables/lists inside `with st.expander('📋 Raw Technical Telemetry & Rule Checks')`.

    `headline` is either a literal string (legacy, English-only) or a list of top-level key names
    in `ai` whose text (or its `_ar` bilingual sibling) is fetched and joined.
    `sections` is a list of (title, key_name) where key_name is looked up in `ai` the same way, so
    each section automatically switches to its Arabic sibling list when the toggle is set to AR.
    Charts (gauge/radar/donut) and the Graphviz attack-chain stay strictly English in both modes,
    per spec, regardless of the language toggle below.
    """
    dash = (ai or {}).get("dashboard") or {}
    meta = (ai or {}).get("meta") or {}
    provider = meta.get("provider", "offline")
    model = meta.get("model", "template")
    confidence = ai.get("confidence", "medium")
    kev_count = len(ai.get("kev_matches") or [])
    badge = "🟢 LIVE AI" if provider not in (None, "offline") else "⚪ OFFLINE ENGINE"

    # --- Language toggle + PDF export buttons, at the very top (per spec) ---------------------
    lang = _language_toggle(key)
    _pdf_download_buttons(ai, key=key, scanner_name=scanner_name or key, target=target)

    st.markdown(
        f'<div style="display:flex;gap:.6rem;align-items:center;margin:.6rem 0 .4rem;flex-wrap:wrap;">'
        f'<span style="font-size:1.05rem;font-weight:700;">🧠 AI Intelligence &amp; Visual Dashboard</span>'
        f'<span style="background:#1e293b;border:1px solid #334155;border-radius:999px;padding:.15rem .7rem;font-size:.75rem;color:#94a3b8;">'
        f'{badge} &middot; {provider} / {model}</span>'
        f'<span style="background:#1e293b;border:1px solid #334155;border-radius:999px;padding:.15rem .7rem;font-size:.75rem;color:#94a3b8;">'
        f'confidence: {confidence}</span></div>', unsafe_allow_html=True)

    # --- Headline ------------------------------------------------------------------------------
    if isinstance(headline, (list, tuple)):
        headline_text = "\n\n".join(str(_t(ai, k, lang) or "") for k in headline if _t(ai, k, lang))
    else:
        headline_text = headline or ""
    if headline_text:
        if lang == "ar":
            st.markdown(_rtl_div(headline_text, "ar", extra_style="background:rgba(56,189,248,.12);border:1px solid rgba(56,189,248,.4);"
                                 "border-radius:.5rem;padding:.75rem 1rem;color:#e2e8f0;line-height:1.6;margin-bottom:.5rem;"),
                       unsafe_allow_html=True)
        else:
            st.info(headline_text)

    # --- Charts: ALWAYS English, in both language modes (per spec) ----------------------------
    c1, c2, c3 = st.columns(3)
    with c1:
        st.plotly_chart(risk_gauge_fig(dash.get("risk_score", 0)), use_container_width=True, key=_uid(f"{key}-gauge"))
    with c2:
        st.plotly_chart(posture_radar_fig(dash.get("posture_scores") or {}), use_container_width=True, key=_uid(f"{key}-radar"))
    with c3:
        donut = severity_donut_fig(severity_counts or {}, kev_count)
        if donut is not None:
            st.plotly_chart(donut, use_container_width=True, key=_uid(f"{key}-donut"))
        else:
            st.markdown('<div style="height:240px;display:flex;align-items:center;justify-content:center;color:#64748b;font-size:.85rem;">No severity-tagged findings to chart.</div>', unsafe_allow_html=True)

    # --- Attack-chain diagram: ALWAYS English node/edge labels (per spec) ----------------------
    nodes = dash.get("attack_chain_nodes") or []
    if nodes:
        st.markdown("**⚔️ Visual Attack-Chain (AI-reconstructed kill chain)**")
        st.graphviz_chart(attack_chain_dot(nodes, dash.get("attack_chain_edges") or []), use_container_width=True)

    # --- Attacker persona: bilingual -----------------------------------------------------------
    persona = _t(dash, "attacker_persona_simulation", lang) or ""
    if persona:
        label = "🎭 محاكاة شخصية المهاجم" if lang == "ar" else "🎭 ATTACKER PERSONA SIMULATION"
        inner = (f'<div style="font-size:.78rem;color:#f97316;font-weight:700;margin-bottom:.25rem;">{label}</div>'
                 f'<div style="font-size:.92rem;color:#e2e8f0;line-height:1.6;">{persona}</div>')
        st.markdown(_rtl_div(inner, lang, extra_style="border-{side}:3px solid #f97316;background:#1e293b;padding:.7rem 1rem;"
                             "border-radius:0 .5rem .5rem 0;margin:.4rem 0;".format(side="right" if lang == "ar" else "left")),
                   unsafe_allow_html=True)

    # --- Narrative sections (business-logic risks, priority fixes, etc.): bilingual -----------
    if sections:
        cols = st.columns(len(sections))
        for col, (title, items_key) in zip(cols, sections):
            items = _t(ai, items_key, lang) or []
            with col:
                if lang == "ar":
                    st.markdown(_rtl_div(f"<strong>{title}</strong>", "ar"), unsafe_allow_html=True)
                    for item in (items or [])[:12]:
                        st.markdown(_rtl_div(f"• {item}", "ar"), unsafe_allow_html=True)
                else:
                    st.markdown(f"**{title}**")
                    for item in (items or [])[:12]:
                        st.markdown(f"- {item}")

    # --- Architectural hardening: code/config patches stay English always ---------------------
    hardening = dash.get("architectural_hardening") or []
    if hardening:
        st.markdown("**🛠️ Architectural Hardening — ready-to-apply patches**")
        for h in hardening:
            with st.expander(h.get("title", "Patch")):
                st.code(h.get("patch", ""), language=None)

    # --- Novel AI-discovered findings: bilingual title/detail, English severity badge ---------
    novel = dash.get("novel_findings") or []
    if novel:
        label = "🧠 اكتشافات ذكاء اصطناعي جديدة — بخلاف القواعد الثابتة" if lang == "ar" else "🧠 AI-Discovered (Novel) — beyond static rules"
        st.markdown(f"**{label}**")
        for n in novel:
            sev = n.get("severity", "MEDIUM")
            color = SEV_COLORS.get(sev, "#64748b")
            title = n.get("title_ar") if lang == "ar" and n.get("title_ar") else n.get("title", "")
            detail = n.get("detail_ar") if lang == "ar" and n.get("detail_ar") else n.get("detail", "")
            badge_txt = f"🧠 {'اكتشاف جديد' if lang == 'ar' else 'AI-Discovered (Novel)'} · {sev}"
            inner = (f'<span style="background:{color};color:#0f172a;border-radius:999px;padding:.1rem .6rem;font-size:.7rem;font-weight:700;">{badge_txt}</span>'
                     f'<div style="margin-top:.35rem;font-weight:600;color:#e2e8f0;">{title}</div>'
                     f'<div style="font-size:.85rem;color:#94a3b8;margin-top:.15rem;">{detail}</div>')
            st.markdown(_rtl_div(inner, lang, extra_style=f"border:1px solid {color}66;background:#1e293b;border-radius:.5rem;padding:.6rem .9rem;margin-bottom:.4rem;"),
                       unsafe_allow_html=True)
