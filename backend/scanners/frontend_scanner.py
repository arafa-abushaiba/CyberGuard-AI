"""
Frontend (React / JS / TS / HTML) security scanner: XSS sinks, DOM injection, unsafe redirects,
hard-coded secrets, insecure transport and weak browser-side token storage.

Regex/line based (JS cannot be parsed with the stdlib), with comment stripping, so it is a fast
triage engine - findings are leads to review, not formal proofs (the Python path has Z3 proofs).
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended, severity_counts_from
from backend.rag.enrich import kev_matches_for, kev_prompt_block

FRONTEND_EXT = {".js", ".jsx", ".ts", ".tsx", ".html", ".htm", ".mjs", ".cjs", ".vue"}

# id, title, regex, cwe, severity, message, fix
RULES: list[tuple[str, str, str, str, str, str, str]] = [
    ("CG-FE-XSS-001", "dangerouslySetInnerHTML", r"dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:\s*(?!['\"`][^$'\"`]*['\"`]\s*\}?\})", "CWE-79", "HIGH",
     "React renders raw HTML from a non-literal value (XSS if it contains user data).", "Sanitize with DOMPurify.sanitize(html) or render as text/JSX."),
    ("CG-FE-XSS-002", "innerHTML / outerHTML assignment", r"\.(?:innerHTML|outerHTML)\s*(?:\+)?=(?!=)\s*(?!['\"`]\s*['\"`])", "CWE-79", "HIGH",
     "Assigning a string to innerHTML parses it as HTML (DOM XSS).", "Use textContent, or DOMPurify.sanitize() before assigning."),
    ("CG-FE-XSS-003", "document.write", r"\bdocument\.write(?:ln)?\s*\(", "CWE-79", "HIGH", "document.write injects raw markup.", "Create nodes with createElement/textContent."),
    ("CG-FE-XSS-004", "insertAdjacentHTML", r"\.insertAdjacentHTML\s*\(", "CWE-79", "MEDIUM", "Parses a string as HTML.", "Sanitize input or use insertAdjacentText."),
    ("CG-FE-XSS-005", "jQuery .html() with variable", r"\$\([^)]*\)\.(?:html|append|prepend|after|before)\s*\(\s*(?!['\"`][^$'\"`]*['\"`]\s*\))[A-Za-z_$]", "CWE-79", "MEDIUM",
     "jQuery HTML insertion with a non-literal.", "Use .text() or sanitize first."),
    ("CG-FE-XSS-006", "javascript: URL", r"(?:href|src|action)\s*=\s*[{\"'`]*\s*javascript:", "CWE-79", "HIGH", "javascript: URLs execute script.", "Use event handlers or real URLs."),
    ("CG-FE-XSS-007", "Inline event handler (HTML)", r"<[a-zA-Z][^>]*\son(?:click|error|load|mouseover|focus|submit)\s*=", "CWE-79", "LOW",
     "Inline handlers prevent a strict CSP.", "Attach handlers with addEventListener and drop 'unsafe-inline' from CSP."),
    ("CG-FE-INJ-001", "eval / new Function", r"(?<![\w.])(?:eval\s*\(|new\s+Function\s*\()", "CWE-95", "CRITICAL", "Dynamic code execution.", "Remove eval; use JSON.parse or explicit logic."),
    ("CG-FE-INJ-002", "String timer", r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]", "CWE-95", "MEDIUM", "setTimeout/Interval with a string evaluates code.", "Pass a function instead."),
    ("CG-FE-REDIR-001", "Open redirect / DOM-based navigation", r"(?:window\.)?location(?:\.href)?\s*=\s*(?:[^;\n]*(?:location\.(?:hash|search)|document\.referrer|URLSearchParams|searchParams|params\.|query\.))", "CWE-601", "MEDIUM",
     "Navigation target derived from user-controlled input.", "Validate against an allow-list of paths/origins."),
    ("CG-FE-MSG-001", "postMessage wildcard origin", r"\.postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)", "CWE-345", "MEDIUM", "Message can be received by any origin.", "Use the exact target origin."),
    ("CG-FE-MSG-002", "message listener without origin check", r"addEventListener\s*\(\s*['\"]message['\"](?![\s\S]{0,300}\.origin)", "CWE-346", "MEDIUM", "No origin validation visible.", "Check event.origin against an allow-list."),
    ("CG-FE-NAV-001", "target=_blank without rel=noopener", r"<a\b(?=[^>]*target\s*=\s*[{\"']?_blank)(?![^>]*rel\s*=\s*[{\"'][^\"'}]*noopener)[^>]*>", "CWE-1022", "LOW",
     "Opened page can access window.opener (reverse tabnabbing).", 'Add rel="noopener noreferrer".'),
    ("CG-FE-STORE-001", "Token in localStorage/sessionStorage", r"(?:local|session)Storage\.setItem\s*\(\s*['\"`][^'\"`]*(?:token|jwt|auth|session|secret|password)[^'\"`]*['\"`]", "CWE-922", "MEDIUM",
     "Any XSS can steal tokens kept in web storage.", "Use HttpOnly, Secure, SameSite cookies."),
    ("CG-FE-NET-001", "Cleartext http:// endpoint", r"['\"`]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas\.|\[::1\])[^'\"`\s]+", "CWE-319", "MEDIUM", "Traffic is not encrypted.", "Use https://."),
    ("CG-FE-SRI-001", "External script without integrity (SRI)", r"<script\b(?=[^>]*\ssrc\s*=\s*[\"']https?://)(?![^>]*\sintegrity\s*=)[^>]*>", "CWE-829", "MEDIUM",
     "CDN compromise would run attacker code on your page.", 'Add integrity="sha384-..." crossorigin="anonymous" or self-host.'),
    ("CG-FE-RAND-001", "Math.random for secrets", r"Math\.random\(\)[^;\n]*(?:token|key|secret|password|nonce|session|csrf)|(?:token|key|secret|password|nonce|session|csrf)[^;\n]*Math\.random\(\)", "CWE-338", "MEDIUM",
     "Math.random is predictable.", "Use crypto.getRandomValues()."),
    ("CG-FE-LOG-001", "Sensitive value logged", r"console\.(?:log|debug|info)\s*\([^)]*(?:password|token|secret|apikey|api_key|authorization)", "CWE-532", "LOW", "Secrets in browser logs.", "Remove the log."),
    ("CG-FE-CORS-001", "CORS / credentials wildcard header in code", r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]", "CWE-942", "MEDIUM", "Any site can read responses.", "Allow-list origins."),
    ("CG-FE-ENV-001", "Secret exposed through a public build-time env var", r"process\.env\.(?:REACT_APP|NEXT_PUBLIC|VITE|VUE_APP|GATSBY|EXPO_PUBLIC)_\w*(?:SECRET|PRIVATE|PASSWORD|PASSWD|TOKEN|API_?KEY)\w*", "CWE-200", "HIGH",
     "REACT_APP_/NEXT_PUBLIC_/VITE_ variables are inlined into the JavaScript bundle - every visitor can read this 'secret'.", "Keep secrets on the server; expose only a backend endpoint (BFF) to the browser, and rotate the exposed value."),
    ("CG-FE-SSL-001", "TLS verification disabled", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "CWE-295", "HIGH", "Man-in-the-middle possible.", "Enable certificate validation."),
]
SECRET_RULES: list[tuple[str, str, re.Pattern]] = [
    ("CG-FE-SEC-001", "AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("CG-FE-SEC-002", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("CG-FE-SEC-003", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("CG-FE-SEC-004", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("CG-FE-SEC-005", "Stripe live secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("CG-FE-SEC-006", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("CG-FE-SEC-007", "Hard-coded credential", re.compile(r"(?i)\b\w*(?:password|passwd|secret|api[_-]?key|apikey|access[_-]?token)\w*\b\s*[:=]\s*['\"`](?!\s*['\"`])(?!process\.env)([^'\"`\s]{8,})['\"`]")),
    ("CG-FE-SEC-008", "JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
]
PLACEHOLDER = re.compile(r"(?i)^(your|xxx|changeme|example|placeholder|<|\$\{|process\.env|\*{3,}|test|demo|dummy|password|secret)")
SEV_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def _strip_js_comments(src: str) -> str:
    """Blank out /* */ and // comments (keeping newlines so line numbers stay right)."""
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group())
    src = re.sub(r"/\*[\s\S]*?\*/", blank, src)
    src = re.sub(r"<!--[\s\S]*?-->", blank, src)
    return re.sub(r"(?<![:\"'\\])//[^\n]*", blank, src)


def scan_frontend(source: str, filename: str = "app.jsx", enrich_kev: bool = True) -> dict[str, Any]:
    clean = _strip_js_comments(source)
    lines = source.splitlines()
    findings: list[dict] = []
    seen: set[tuple] = set()
    for rid, title, pat, cwe, sev, msg, fix in RULES:
        flags = re.IGNORECASE if rid.startswith(("CG-FE-NAV", "CG-FE-SRI")) else 0
        for m in re.finditer(pat, clean, flags):
            line = clean.count("\n", 0, m.start()) + 1
            if (rid, line) in seen:
                continue
            seen.add((rid, line))
            findings.append({"rule_id": rid, "title": title, "line": line, "level": SEV_LEVEL[sev], "severity": sev, "cwe": cwe, "message": msg,
                             "fix": fix, "snippet": (lines[line - 1].strip() if line <= len(lines) else "")[:200], "file": filename})
    for rid, title, pat in SECRET_RULES:
        for m in pat.finditer(clean):
            val = m.group(1) if m.groups() else m.group()
            if PLACEHOLDER.match(val):
                continue
            line = clean.count("\n", 0, m.start()) + 1
            if (rid, line) in seen or (rid == "CG-FE-SEC-007" and any(f["line"] == line and f["rule_id"].startswith("CG-FE-SEC") for f in findings)):
                continue
            seen.add((rid, line))
            snippet = (lines[line - 1].strip() if line <= len(lines) else "")
            snippet = snippet.replace(val, val[:4] + "***") if val in snippet else snippet
            findings.append({"rule_id": rid, "title": title, "line": line, "level": "error", "severity": "HIGH", "cwe": "CWE-798",
                             "message": f"{title} embedded in client-side code - anyone can read it.", "fix": "Revoke/rotate it and move it to a server-side secret store.",
                             "snippet": snippet[:200], "file": filename})
    findings.sort(key=lambda f: (f["line"], f["rule_id"]))
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    stack = [n for n, p in (("React", r"from\s+['\"]react['\"]|React\.|useState\("), ("Next.js", r"next/|getServerSideProps"), ("Vue", r"\bVue\b|<template>"),
                            ("Angular", r"@angular/|@Component"), ("jQuery", r"\$\(|jQuery")) if re.search(p, source)]
    kev = kev_matches_for([*stack, *{f["title"] for f in findings}, *{f["cwe"] for f in findings}], limit=6) if enrich_kev else []
    return {"file": filename, "framework_hints": stack, "lines": len(lines), "findings": findings, "kev_matches": kev,
            "summary": {"total": len(findings), "by_severity": by_sev, "by_rule": {r: sum(1 for f in findings if f["rule_id"] == r) for r in sorted({f["rule_id"] for f in findings})}}}


_REL_FIX = re.compile(r"(<a\b(?=[^>]*target\s*=\s*[{\"']?_blank)(?![^>]*rel\s*=)[^>]*?)(\s*/?>)", re.I)


def autofix_frontend(source: str) -> tuple[str, list[str]]:
    """Only mechanical, behaviour-preserving fixes are applied (reverse-tabnabbing). Everything else stays manual."""
    applied: list[str] = []
    def fix(m: re.Match) -> str:
        applied.append("added rel=\"noopener noreferrer\" to target=_blank link")
        return m.group(1) + ' rel="noopener noreferrer"' + m.group(2)
    return _REL_FIX.sub(fix, source), applied


# --------------------------------------------------------------------------- AI deep analysis + auto-patch
AI_SYSTEM = (
    "You are a senior application security engineer reviewing a React/JavaScript/TypeScript/HTML file. You are given the raw source code, the "
    "framework detected, a list of findings already flagged by a fast pattern-based scanner, AND a structural index extracted from the real "
    "component tree: component names, props/state hook usage (component_tree, props_and_state_flow), the exact DOM-sink call sites (dom_sinks), "
    "and the exact API fetch/axios/$.ajax call sites with their endpoints (api_fetch_calls). Use this structural index to ground your analysis in "
    "THIS file's actual components/props/sinks/endpoints by name - never write about 'the component' or 'an API call' generically when you have "
    "the real name or line available. Perform a DEEPER contextual review: real XSS "
    "data flow (does untrusted input actually reach the sink?), broken authentication/authorization logic in the component, and any secret or "
    "token leakage, beyond what the pattern scanner found. Then produce a fully patched version of the ENTIRE file that fixes every real issue "
    "(sanitize HTML with a safe approach, move secrets out of client code behind an env/server call, fix insecure storage, add rel=noopener, etc.) "
    "while preserving all unrelated behaviour and the file's structure/exports. Reply with ONE JSON object with keys: "
    "diagnosis (string: a specific, contextual security diagnosis of THIS file, not generic advice), "
    "changes (array of short strings, one per concrete change made), "
    "patched_code (string: the complete patched file content), confidence (low|medium|high). "
    "Never invent vulnerabilities not supported by the code. If the file is already safe, say so and return it unchanged."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _offline_frontend_report(source: str, filename: str, findings: list[dict]) -> tuple[str, list[str], str]:
    """Deterministic fallback when no LLM is available: mechanical autofix only, plus a rule-based diagnosis."""
    patched, applied = autofix_frontend(source)
    if findings:
        top = sorted(findings, key=lambda f: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[f["severity"]])[:5]
        diag = (f"Offline rule-based diagnosis (no AI key configured): {len(findings)} finding(s) in {filename}. "
                "Highest-priority issues: " + "; ".join(f"line {f['line']} {f['title']} ({f['cwe']})" for f in top) + ". "
                + ("Mechanical fixes were applied automatically (see 'changes'); the rest need a manual code change "
                   "(sanitize HTML, move secrets server-side, use crypto-secure randomness, etc.) - add a Gemini/Groq API key for an AI-generated patch.")
                if len(findings) > len(applied) else "All findings were mechanically auto-fixable.")
    else:
        diag = f"Offline rule-based diagnosis (no AI key configured): no pattern-based findings in {filename}."
    return diag, applied, patched


def _frontend_dashboard_fallback(findings: list[dict], kev: list[dict]) -> dict[str, Any]:
    return default_extended(severity_counts_from(findings), [f["title"] for f in findings], len(kev))


# -- rich raw-context extraction (component tree / props-state / DOM sinks / fetch calls) ------------------
_COMPONENT_PAT = re.compile(
    r"(?:function\s+([A-Z]\w*)\s*\(([^)]*)\)|const\s+([A-Z]\w*)\s*=\s*(?:\([^)]*\)|[A-Za-z_$]\w*)\s*=>|"
    r"class\s+(\w+)\s+extends\s+(?:React\.)?Component)")
_HOOK_PAT = re.compile(r"\b(use(?:State|Reducer|Context|Effect|Memo|Callback|Ref))\s*\(([^)]{0,80})")
_PROPS_PAT = re.compile(r"\bprops\.(\w+)\b|\{\s*([\w,\s]+)\s*\}\s*(?::\s*\w+\s*)?\)\s*=>")
_DOM_SINK_PAT = re.compile(r"\.(?:innerHTML|outerHTML)\s*=|dangerouslySetInnerHTML|document\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\beval\s*\(")
_FETCH_PAT = re.compile(r"(?:fetch\s*\(\s*([`'\"][^`'\"]*[`'\"]|\w[\w.]*)|axios\.(?:get|post|put|patch|delete)\s*\(\s*([`'\"][^`'\"]*[`'\"]|\w[\w.]*)|\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*([`'\"][^`'\"]*[`'\"]))")


def extract_react_context(source: str, max_items: int = 25) -> dict[str, list[str]]:
    """Pull a lightweight, regex-based component tree / props-state flow / DOM-sink / API-fetch-call index out
    of the raw JSX/TSX/JS source, so the LLM gets concrete structural context instead of re-deriving it itself
    from 40k characters of raw text. This feeds `novel_findings` with target-specific detail (component names,
    hook usage, exact sink lines, exact fetch endpoints) rather than generic React-security boilerplate."""
    clean = _strip_js_comments(source)
    lines = source.splitlines()

    def lineno(pos: int) -> int:
        return clean.count("\n", 0, pos) + 1

    components: list[str] = []
    for m in _COMPONENT_PAT.finditer(clean):
        name = m.group(1) or m.group(3) or m.group(4)
        if name:
            components.append(f"{name}  [line {lineno(m.start())}]")

    hooks: list[str] = []
    for m in _HOOK_PAT.finditer(clean):
        hooks.append(f"{m.group(1)}({m.group(2).strip()})  [line {lineno(m.start())}]")

    props: set[str] = set()
    for m in _PROPS_PAT.finditer(clean):
        if m.group(1):
            props.add(m.group(1))
        elif m.group(2):
            props.update(p.strip() for p in m.group(2).split(",") if p.strip().isidentifier())

    dom_sinks: list[str] = []
    for m in _DOM_SINK_PAT.finditer(clean):
        ln = lineno(m.start())
        snippet = (lines[ln - 1].strip() if ln <= len(lines) else "")[:160]
        dom_sinks.append(f"line {ln}: {snippet}")

    api_calls: list[str] = []
    for m in _FETCH_PAT.finditer(clean):
        endpoint = next((g for g in m.groups() if g), "(dynamic)")
        api_calls.append(f"line {lineno(m.start())}: {endpoint}")

    return {
        "components": components[:max_items],
        "props_and_state_flow": (sorted(props)[:max_items]) + hooks[:max_items],
        "dom_sinks": dom_sinks[:max_items],
        "api_fetch_calls": api_calls[:max_items],
    }


def ai_harden_frontend(source: str, filename: str, report: Optional[dict] = None, engine: Any = None, provider: str = "auto") -> dict[str, Any]:
    """Deep contextual AI diagnosis + full-file auto-patch for a frontend file (Gemini 2.5 Flash -> Groq -> deterministic fallback)."""
    report = report or scan_frontend(source, filename)
    findings = report["findings"]
    if engine is not None and provider != "offline":
        react_ctx = extract_react_context(source)
        prompt = json.dumps({"filename": filename, "framework_hints": report["framework_hints"],
                             "scanner_findings": [{k: f[k] for k in ("rule_id", "title", "line", "severity", "cwe", "message")} for f in findings][:30],
                             "component_tree": react_ctx["components"], "props_and_state_flow": react_ctx["props_and_state_flow"],
                             "dom_sinks": react_ctx["dom_sinks"], "api_fetch_calls": react_ctx["api_fetch_calls"]})
        prompt += kev_prompt_block(report.get("kev_matches", []))
        prompt += "\n\nSOURCE CODE:\n```\n" + source[:40000] + "\n```"
        try:
            data, meta = engine.complete_json(AI_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("patched_code"), str) and data["patched_code"].strip():
            fallback_dash = _frontend_dashboard_fallback(findings, report.get("kev_matches", []))
            return {"ai_used": True, "diagnosis": data.get("diagnosis", "").strip() or "(no diagnosis text returned)",
                    "changes": [str(c) for c in data.get("changes", [])][:30], "patched_code": data["patched_code"],
                    "confidence": data.get("confidence", "medium"), "meta": meta, "kev_matches": report.get("kev_matches", []),
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    diag, applied, patched = _offline_frontend_report(source, filename, findings)
    return {"ai_used": False, "diagnosis": diag, "changes": applied, "patched_code": patched, "confidence": "low" if findings else "high",
            "meta": {"provider": "offline", "model": "template"}, "kev_matches": report.get("kev_matches", []),
            "dashboard": _frontend_dashboard_fallback(findings, report.get("kev_matches", []))}
