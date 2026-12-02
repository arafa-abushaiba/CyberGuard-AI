"""
backend/pdf_report.py - builds a clean, single-language executive PDF report (English or Arabic)
from any scanner's AI dashboard dict (the `dashboard` sub-object every scanner's AI layer now
returns via backend/ai_common.py, plus that scanner's own narrative fields and their `_ar`
bilingual siblings).

Uses reportlab (already a project dependency) for layout, and arabic-reshaper + python-bidi to
produce correctly connected, right-to-left Arabic glyphs with a bundled Noto Sans Arabic font -
reportlab has no native Arabic shaping/BiDi support, so without this step Arabic text renders as
disconnected, reversed letterforms.
"""
from __future__ import annotations

import io
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.enums import TA_LEFT, TA_RIGHT
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

try:
    import arabic_reshaper
    from bidi.algorithm import get_display
    _AR_LIBS_OK = True
except Exception:
    _AR_LIBS_OK = False

_FONT_PATH = Path(__file__).resolve().parent / "assets" / "fonts" / "NotoSansArabic-Regular.ttf"
_AR_FONT = "NotoSansArabic"
_ar_font_ready = False


def _ensure_arabic_font() -> bool:
    global _ar_font_ready
    if _ar_font_ready:
        return True
    if not _FONT_PATH.exists():
        return False
    pdfmetrics.registerFont(TTFont(_AR_FONT, str(_FONT_PATH)))
    _ar_font_ready = True
    return True


def _ar_shape(text: str) -> str:
    """Reshape (connect letterforms) + BiDi-reorder Arabic text for reportlab's naive LTR renderer."""
    if not text or not _AR_LIBS_OK:
        return text or ""
    return get_display(arabic_reshaper.reshape(text))


SEV_COLOR = {"CRITICAL": colors.HexColor("#ef4444"), "HIGH": colors.HexColor("#f97316"),
             "MEDIUM": colors.HexColor("#eab308"), "LOW": colors.HexColor("#38bdf8")}

LABELS = {
    "en": {"title": "CyberGuard AI — Executive Security Report", "target": "Target", "scanner": "Scanner",
           "generated": "Generated", "risk_score": "Threat Risk Score", "posture": "Security Posture (5-Axis)",
           "kev": "CISA KEV Matches (Actively Exploited)", "attack_chain": "Attack Chain",
           "persona": "Attacker Persona Simulation", "business_risks": "Business-Logic / Narrative Risks",
           "novel": "AI-Discovered (Novel) Findings", "priority_fixes": "Priority Fixes", "confidence": "Confidence",
           "engine": "AI Engine"},
    "ar": {"title": "تقرير الأمن التنفيذي — CyberGuard AI", "target": "الهدف", "scanner": "نوع الفحص",
           "generated": "تاريخ الإصدار", "risk_score": "درجة خطر التهديد", "posture": "الوضع الأمني (5 محاور)",
           "kev": "تطابقات CISA KEV (مستغلة فعليًا)", "attack_chain": "سلسلة الهجوم (Attack Chain)",
           "persona": "محاكاة شخصية المهاجم", "business_risks": "مخاطر منطقية / سردية",
           "novel": "اكتشافات ذكاء اصطناعي جديدة (غير قائمة على القواعد)", "priority_fixes": "الإصلاحات ذات الأولوية",
           "confidence": "مستوى الثقة", "engine": "محرك الذكاء الاصطناعي"},
}


def _styles(lang: str) -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    is_ar = lang == "ar" and _ensure_arabic_font()
    font, font_bold = (_AR_FONT, _AR_FONT) if is_ar else ("Helvetica", "Helvetica-Bold")
    align = TA_RIGHT if lang == "ar" else TA_LEFT
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontName=font_bold, alignment=align, textColor=colors.HexColor("#0f172a")),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName=font_bold, alignment=align, textColor=colors.HexColor("#1e293b"), spaceBefore=14, spaceAfter=6),
        "body": ParagraphStyle("body", parent=base["BodyText"], fontName=font, alignment=align, leading=16, fontSize=10.3),
        "small": ParagraphStyle("small", parent=base["BodyText"], fontName=font, alignment=align, fontSize=8.8, textColor=colors.HexColor("#475569")),
        "bullet": ParagraphStyle("bullet", parent=base["BodyText"], fontName=font, alignment=align, fontSize=10.2, spaceAfter=4),
        "bullet_en": ParagraphStyle("bullet_en", parent=base["BodyText"], fontName="Helvetica", alignment=TA_LEFT, fontSize=10.2, spaceAfter=4),
    }


def _esc(text: str) -> str:
    return (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _p(text: str, style: ParagraphStyle, lang: str) -> Paragraph:
    text = _esc(str(text))
    if lang == "ar":
        text = _ar_shape(text)
    return Paragraph(text, style)


def _field(d: dict, base_key: str, lang: str) -> Any:
    """Fetch base_key (or its base_key_ar sibling when lang=='ar' and it was actually returned),
    falling back to the English value when no Arabic translation exists (offline mode)."""
    if lang == "ar":
        v = d.get(f"{base_key}_ar")
        if v not in (None, "", []):
            return v
    return d.get(base_key)


def build_report_pdf(ai: dict, lang: str, *, scanner_name: str, target: str = "", generated_at: str = "") -> bytes:
    """Render one scanner's AI-report dict into a single-language executive PDF.

    `ai` must contain a 'dashboard' sub-object (risk_score, posture_scores, attack_chain_nodes,
    attacker_persona_simulation[_ar], novel_findings[...]) and may contain 'kev_matches', 'meta',
    'confidence', and any of the scanner's own narrative fields plus their *_ar siblings.
    """
    lang = "ar" if lang == "ar" else "en"
    L = LABELS[lang]
    st = _styles(lang)
    dash = ai.get("dashboard") or {}
    meta = ai.get("meta") or {}
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=1.6 * cm, bottomMargin=1.6 * cm, leftMargin=1.8 * cm, rightMargin=1.8 * cm)
    story: list = [_p(L["title"], st["title"], lang), Spacer(1, 8)]

    meta_rows = [[L["scanner"], scanner_name], [L["target"], target or "-"], [L["generated"], generated_at or "-"],
                 [L["engine"], f"{meta.get('provider', 'offline')} / {meta.get('model', 'template')}"],
                 [L["confidence"], str(ai.get("confidence", "-"))]]
    if lang == "ar":
        meta_rows = [[_ar_shape(label), value] for label, value in meta_rows]
    t = Table(meta_rows, colWidths=[4.3 * cm, 11.4 * cm])
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (-1, -1), st["body"].fontName), ("FONTSIZE", (0, 0), (-1, -1), 9.3),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#475569")),
        ("ALIGN", (0, 0), (-1, -1), "RIGHT" if lang == "ar" else "LEFT"),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor("#e2e8f0")),
    ]))
    story += [t, Spacer(1, 10), HRFlowable(width="100%", color=colors.HexColor("#cbd5e1")), Spacer(1, 6)]

    # Risk score / posture: numbers + axis labels stay English in BOTH languages (per spec).
    story.append(_p(f"{L['risk_score']}:  {dash.get('risk_score', 0)} / 100", st["h2"], lang))
    posture = dash.get("posture_scores") or {}
    if posture:
        axes = ["Auth", "Transport", "Injection", "Supply-Chain", "Exposure"]
        pt = Table([axes, [str(posture.get(a, "-")) for a in axes]], colWidths=[3.14 * cm] * 5)
        pt.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), "Helvetica"), ("FONTSIZE", (0, 0), (-1, -1), 8.6),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ]))
        story += [Spacer(1, 2), _p(L["posture"], st["small"], lang), Spacer(1, 3), pt]
    story.append(Spacer(1, 10))

    kev = ai.get("kev_matches") or []
    if kev:
        story.append(_p(L["kev"], st["h2"], lang))
        for k in kev[:12]:
            cve = k.get("cve_id") or k.get("id") or "-"
            name = k.get("name") or k.get("vulnerability_name") or ""
            story.append(_p(f"• {cve} — {name}", st["bullet_en"], "en"))   # CVE IDs/names stay English always
        story.append(Spacer(1, 8))

    nodes = dash.get("attack_chain_nodes") or []
    if nodes:
        story.append(_p(L["attack_chain"], st["h2"], lang))
        story.append(_p(" → ".join(nodes), st["bullet_en"], "en"))   # kill-chain node labels stay English (per spec)
        story.append(Spacer(1, 8))

    persona = _field({**ai, **dash}, "attacker_persona_simulation", lang)
    if persona:
        story.append(_p(L["persona"], st["h2"], lang))
        story.append(_p(persona, st["body"], lang))
        story.append(Spacer(1, 8))

    biz = (_field(ai, "business_logic_risks", lang) or _field(ai, "changes", lang)
           or _field(ai, "attack_chains", lang) or _field(ai, "impact_analysis", lang))
    if biz:
        story.append(_p(L["business_risks"], st["h2"], lang))
        for item in (biz if isinstance(biz, list) else [biz])[:15]:
            story.append(_p(f"• {item}", st["bullet"], lang))
        story.append(Spacer(1, 8))

    novel = dash.get("novel_findings") or []
    if novel:
        story.append(_p(L["novel"], st["h2"], lang))
        for n in novel[:10]:
            title = n.get("title_ar") if lang == "ar" and n.get("title_ar") else n.get("title", "")
            detail = n.get("detail_ar") if lang == "ar" and n.get("detail_ar") else n.get("detail", "")
            story.append(_p(f"[{n.get('severity', 'MEDIUM')}] {title}", st["bullet"], lang))
            if detail:
                story.append(_p(detail, st["small"], lang))
        story.append(Spacer(1, 8))

    fixes = (_field(ai, "priority_fixes", lang) or _field(ai, "priority_order", lang) or _field(ai, "upgrade_plan", lang)
             or _field(ai, "architectural_remediation", lang) or _field(ai, "remediation", lang))
    if fixes:
        story.append(_p(L["priority_fixes"], st["h2"], lang))
        for item in (fixes if isinstance(fixes, list) else [fixes])[:15]:
            story.append(_p(f"• {item}", st["bullet"], lang))

    doc.build(story)
    return buf.getvalue()
