"""
Shared executive-dashboard helpers used by every scanner's AI layer (web_auditor, frontend_scanner,
osv_scanner, project_audit, binary_rea_scanner, healer).

Every scanner's AI prompt now asks Gemini/Groq for one extra top-level JSON key, "dashboard", containing
the data the frontend needs to render the AI-first Executive Risk Gauge, 5-axis Security Posture Radar,
Attack-Chain graph, attacker persona narrative, ready-to-apply hardening patches and novel AI-discovered
findings. This module provides:

* EXTENDED_SCHEMA_INSTRUCTIONS - text appended to every AI_SYSTEM prompt describing the "dashboard" object.
* default_extended(...)        - deterministic offline fallback (works with zero AI calls).
* parse_extended(...)          - safely parses/clamps whatever the model actually returned.
"""
from __future__ import annotations

from typing import Any, Iterable, Optional

POSTURE_AXES = ["Auth", "Transport", "Injection", "Supply-Chain", "Exposure"]

_AXIS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Auth": ("auth", "session", "token", "jwt", "login", "credential", "access control", "idor", "bola", "privilege", "password"),
    "Transport": ("tls", "https", "hsts", "transport", "certificate", "cleartext", "http://", "ssl", "encrypt"),
    "Injection": ("injection", "eval", "sql", "xss", "command", "deserializ", "csrf", "xxe", "template", "sanitiz"),
    "Supply-Chain": ("dependency", "cve", "package", "supply chain", "binary", "library", "outdated", "vulnerable version", "osv", "kev"),
    "Exposure": ("exposure", "secret", "leak", "disclosure", "debug", "misconfig", "header", "information", "cors", "verbose"),
}

SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 2, "UNKNOWN": 3}

# Points an LLM-reported risk_score / posture axis may deviate from the deterministic baseline computed
# below from objective findings alone. Keeping this tight (and calling the LLM at temperature=0.0) is what
# makes repeating the same scan on the same target produce a consistent, reproducible score.
RISK_SCORE_CLAMP_TOLERANCE = 5

_SECRET_KEYWORDS = (
    "secret", "api key", "api_key", "apikey", "password", "passwd", "credential", "private key",
    "access key", "token leak", "hardcoded", "hard-coded", "leaked credential", "aws_secret", "connection string",
)
_MISSING_CONTROL_KEYWORDS = (
    "missing", "absent", "not configured", "disabled", "no rate limit", "lack of", "no csrf",
    "no mfa", "not enforced", "not implemented", "no authentication", "unauthenticated endpoint",
    "no authorization", "not validated", "no input validation", "not sanitized",
)
_CRITICAL_EXPOSURE_KEYWORDS = (
    "exposed", "publicly accessible", "debug mode", "admin panel", "directory listing",
    "unauthenticated", "open to the internet", "world-readable", "world readable", "public s3",
    "default credential", "default password", "stack trace", "verbose error", "source map",
)

EXTENDED_SCHEMA_INSTRUCTIONS = (
    "\n\nYour JSON object MUST ALSO include one extra top-level key, \"dashboard\", an object with exactly these keys "
    "(used to render an executive risk dashboard - take this as seriously as the rest of your analysis):\n"
    "- risk_score: integer 0-100, 100 = most urgent/critical overall risk, computed holistically from everything you found "
    "here. Ground this ONLY in objective evidence (severity of findings, CISA KEV matches, leaked secrets, missing controls, "
    "critical exposures) - it will be clamped to within a few points of a deterministic baseline computed from the same "
    "evidence, so do not inflate or deflate it for dramatic effect; a consistent, reproducible number is required.\n"
    "- posture_scores: object with EXACTLY these 5 integer 0-100 keys (100 = perfectly healthy, 0 = totally broken) - score each "
    "axis independently based on the evidence actually present, do NOT default them all to the same number: "
    "\"Auth\", \"Transport\", \"Injection\", \"Supply-Chain\", \"Exposure\".\n"
    "- attack_chain_nodes: array of 3-7 short strings, each one step of the single most realistic kill-chain you can build from "
    "the ACTUAL data given, ordered start to finish, e.g. [\"Unencrypted HTTP\", \"Missing HSTS\", \"POST /login.php (uid, pwd)\", "
    "\"Session-cookie hijack\"]. If there is truly not enough to chain, return a single-node array naming the one real weakness.\n"
    "- attack_chain_edges: array of [from, to] string pairs connecting consecutive attack_chain_nodes entries.\n"
    "- attacker_persona_simulation: string, 3-6 sentences in the voice of a real attacker walking through exactly how they would "
    "chain the discovered findings step by step against this specific target.\n"
    "- architectural_hardening: array of up to 6 objects {\"title\": short string, \"patch\": a concrete, ready-to-apply "
    "code/config snippet or exact command fixing one real finding - never a generic platitude}.\n"
    "- novel_findings: array of up to 8 objects {\"title\": string, \"detail\": string, \"severity\": "
    "\"CRITICAL\"|\"HIGH\"|\"MEDIUM\"|\"LOW\", \"title_ar\": Arabic translation of title, \"detail_ar\": Arabic translation of "
    "detail} containing vulnerabilities or business-logic flaws YOU independently noticed by actually inspecting the raw "
    "artifact/code/spec/dependency-graph given (plus the live CISA KEV context when present), that are NOT already covered by "
    "the static rule-based findings supplied to you. Return an empty array if you genuinely find none - never pad this with "
    "restatements of the rule-based findings. This is your chance to go beyond static rules.\n"
    "  NON-GENERIC REQUIREMENT: every novel_findings entry MUST cite something concrete and specific to THIS target that only "
    "appears in the raw artifact you were given below - an exact function/component/endpoint/route name, a specific line, "
    "variable, parameter, string literal, import, or dependency version actually present in the input. Generic boilerplate "
    "advice that could apply to any target ('use HTTPS everywhere', 'validate all inputs', 'keep dependencies updated') is "
    "FORBIDDEN here - if you cannot point to a specific line/name/value from the actual artifact, omit the finding instead.\n"
    "- attacker_persona_simulation_ar: the Arabic translation of attacker_persona_simulation (see bilingual rules below)."
)

AR_NOTICE = "⚠️ لا تتوفر ترجمة عربية ذكية في الوضع غير المتصل (لا يوجد مفتاح Gemini/Groq). يرجى مراجعة النص الإنجليزي أعلاه."

BILINGUAL_INSTRUCTIONS = (
    "\n\nBILINGUAL OUTPUT (very important): for EVERY top-level field above that contains prose or an array of prose strings "
    "(narrative text meant for a human to read - summaries, risk narratives, business-logic risks, priority fixes/upgrade "
    "plans, diagnoses, changes, remediation, impact analysis, attack narratives, security explanations, diff summaries - "
    "anything that is not a number, an enum, raw code, a file path, or a command), ALSO return a sibling JSON key with the "
    "exact same name plus an \"_ar\" suffix (e.g. \"summary\" -> also return \"summary_ar\", \"priority_fixes\" -> also return "
    "\"priority_fixes_ar\") containing a natural, fluent, professional Arabic rendering of that exact content - NOT a literal "
    "word-for-word translation, but how a native-Arabic-speaking senior security analyst would actually write it. "
    "Inside every *_ar field, KEEP the following untranslated, exactly as in English, inline within the Arabic sentence: "
    "technical acronyms (HSTS, XSS, SQLi, CSRF, MitM, RCE, IDOR, SSRF, TLS, JWT), product/library/framework names, HTTP "
    "methods and status codes, CVE/CWE IDs, file paths, URLs, endpoint paths, code symbols, function/variable names, and "
    "shell/CLI commands. Do NOT invent an Arabic transliteration for these - leave them in Latin script untouched. "
    "Do NOT return _ar siblings for numeric fields, severity enums, confidence, risk_score, posture_scores, attack_chain_nodes/"
    "edges, architectural_hardening patches (code), decompiled_source, patched_code, or upgrade_plan/iocs commands - those stay "
    "English-only in both language modes."
)


def extract_ar_fields(data: dict) -> dict[str, Any]:
    """Pull every '<field>_ar' sibling key a scanner's AI response returned, lightly sanitized/capped."""
    out: dict[str, Any] = {}
    for k, v in (data or {}).items():
        if not str(k).endswith("_ar"):
            continue
        if isinstance(v, str) and v.strip():
            out[k] = v.strip()[:4000]
        elif isinstance(v, list):
            items = [str(x).strip()[:600] for x in v if str(x).strip()]
            if items:
                out[k] = items[:30]
    return out


def severity_counts_from(items: Iterable[dict], sev_key: str = "severity") -> dict[str, int]:
    counts: dict[str, int] = {}
    for it in items:
        s = str((it or {}).get(sev_key) or "UNKNOWN").upper()
        counts[s] = counts.get(s, 0) + 1
    return counts


def _keyword_hit_count(texts: Iterable[Any], keywords: tuple[str, ...]) -> int:
    n = 0
    for t in texts:
        low = str(t).lower()
        if any(k in low for k in keywords):
            n += 1
    return n


def compute_risk_score(
    severity_counts: Optional[dict] = None,
    kev_count: int = 0,
    texts: Optional[Iterable[Any]] = None,
    *,
    secrets_count: Optional[int] = None,
    missing_controls_count: Optional[int] = None,
    critical_exposures_count: Optional[int] = None,
    base: int = 0,
) -> int:
    """Deterministic weighted risk score (0-100), grounded ONLY in objective findings: severity counts,
    CISA KEV matches, leaked secrets, missing security controls, and critical exposures. This is the
    single baseline every one of the 7 scanners computes the same way, so the same target re-scanned
    produces the same number regardless of what the LLM says (see parse_extended's clamp).

    Pass an explicit `secrets_count` / `missing_controls_count` / `critical_exposures_count` when a
    scanner already knows the precise objective count; otherwise it is derived from `texts` (finding
    titles/messages) via keyword heuristics.
    """
    texts = list(texts or [])
    pen = base
    for sev, n in (severity_counts or {}).items():
        pen += SEVERITY_WEIGHT.get(str(sev).upper(), 3) * n
    pen += kev_count * 12
    secrets = secrets_count if secrets_count is not None else _keyword_hit_count(texts, _SECRET_KEYWORDS)
    missing = missing_controls_count if missing_controls_count is not None else _keyword_hit_count(texts, _MISSING_CONTROL_KEYWORDS)
    exposures = critical_exposures_count if critical_exposures_count is not None else _keyword_hit_count(texts, _CRITICAL_EXPOSURE_KEYWORDS)
    pen += secrets * 14 + missing * 6 + exposures * 10
    return max(0, min(100, pen))


def classify_axis_hits(texts: Iterable[Any]) -> dict[str, int]:
    hits = {a: 0 for a in POSTURE_AXES}
    for t in texts:
        low = str(t).lower()
        for axis, kws in _AXIS_KEYWORDS.items():
            if any(k in low for k in kws):
                hits[axis] += 1
    return hits


def compute_posture_scores(texts: Iterable[Any]) -> dict[str, int]:
    hits = classify_axis_hits(list(texts))
    return {axis: max(10, 100 - min(hits[axis], 5) * 18) for axis in POSTURE_AXES}


def default_extended(
    severity_counts: Optional[dict] = None,
    texts: Optional[Iterable[Any]] = None,
    kev_count: int = 0,
    *,
    secrets_count: Optional[int] = None,
    missing_controls_count: Optional[int] = None,
    critical_exposures_count: Optional[int] = None,
) -> dict[str, Any]:
    """Deterministic offline fallback for the 'dashboard' object - renders a real (if coarser) dashboard with zero AI
    calls. This is ALSO the deterministic baseline `parse_extended` clamps the LLM's risk_score/posture_scores to
    (within RISK_SCORE_CLAMP_TOLERANCE points), so this function is the single source of truth for "objective,
    reproducible" scoring across all 7 scanners."""
    texts = list(texts or [])
    risk = compute_risk_score(severity_counts or {}, kev_count, texts, secrets_count=secrets_count,
                              missing_controls_count=missing_controls_count, critical_exposures_count=critical_exposures_count)
    posture = compute_posture_scores(texts)
    return {
        "risk_score": risk,
        "posture_scores": posture,
        "attack_chain_nodes": [],
        "attack_chain_edges": [],
        "attacker_persona_simulation": "",
        "attacker_persona_simulation_ar": "",
        "architectural_hardening": [],
        "novel_findings": [],
    }


def _clamp_int(v: Any, default: int) -> int:
    try:
        return max(0, min(100, int(v)))
    except (TypeError, ValueError):
        return default


def _clamp_near_baseline(v: Any, baseline: int, tolerance: int = RISK_SCORE_CLAMP_TOLERANCE) -> int:
    """Clamp an LLM-reported integer (risk_score or a posture axis) to within `tolerance` points of the
    deterministic baseline. Missing/invalid values fall back to the baseline itself. This is what keeps
    scores reproducible across repeat scans of the same target even though the LLM's wording can vary."""
    try:
        v = int(v)
    except (TypeError, ValueError):
        return baseline
    lo, hi = max(0, baseline - tolerance), min(100, baseline + tolerance)
    return max(lo, min(hi, v))


def parse_extended(data: Any, fallback: dict[str, Any]) -> dict[str, Any]:
    """Safely parse/clamp a model's 'dashboard' object, filling any gap from `fallback`."""
    data = data if isinstance(data, dict) else {}
    posture_in = data.get("posture_scores") if isinstance(data.get("posture_scores"), dict) else {}
    posture = {axis: _clamp_near_baseline(posture_in.get(axis), fallback["posture_scores"][axis]) for axis in POSTURE_AXES}
    nodes = [str(x)[:120] for x in data.get("attack_chain_nodes", []) if str(x).strip()][:8] if isinstance(data.get("attack_chain_nodes"), list) else []
    nodes = nodes or fallback["attack_chain_nodes"]
    edges: list[list[str]] = []
    edges_raw = data.get("attack_chain_edges")
    if isinstance(edges_raw, list):
        for e in edges_raw:
            if isinstance(e, (list, tuple)) and len(e) == 2:
                edges.append([str(e[0])[:120], str(e[1])[:120]])
    if not edges and len(nodes) > 1:
        edges = [[nodes[i], nodes[i + 1]] for i in range(len(nodes) - 1)]
    hardening = []
    for h in (data.get("architectural_hardening") or []):
        if isinstance(h, dict) and str(h.get("title", "")).strip():
            hardening.append({"title": str(h["title"])[:160], "patch": str(h.get("patch", ""))[:2000]})
    novel = []
    for n in (data.get("novel_findings") or []):
        if isinstance(n, dict) and str(n.get("title", "")).strip():
            sev = str(n.get("severity", "")).upper()
            item = {"title": str(n["title"])[:160], "detail": str(n.get("detail", ""))[:600],
                    "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM"}
            if str(n.get("title_ar", "")).strip():
                item["title_ar"] = str(n["title_ar"]).strip()[:160]
            if str(n.get("detail_ar", "")).strip():
                item["detail_ar"] = str(n["detail_ar"]).strip()[:600]
            novel.append(item)
    persona = str(data.get("attacker_persona_simulation", "") or "").strip()[:2000] or fallback["attacker_persona_simulation"]
    persona_ar = str(data.get("attacker_persona_simulation_ar", "") or "").strip()[:2000] or fallback.get("attacker_persona_simulation_ar", "")
    return {
        "risk_score": _clamp_near_baseline(data.get("risk_score"), fallback["risk_score"]),
        "posture_scores": posture,
        "attack_chain_nodes": nodes[:8],
        "attack_chain_edges": edges[:10],
        "attacker_persona_simulation": persona,
        "attacker_persona_simulation_ar": persona_ar,
        "architectural_hardening": hardening[:6],
        "novel_findings": novel[:8],
    }
