"""
Live website & GitHub source auditor.

* audit_url(url)      - HTTP security headers, cookies, CORS, TLS, stack fingerprints, API-spec discovery
                        (+ automatic OpenAPI audit when a spec is exposed).
* fetch_github(url)   - fetch a raw file / blob / gist / whole repo (as ZIP) from GitHub for auditing.

Safety: SSRF protection - only http(s), every hop (including redirects) is resolved and refused when it
points to loopback / private / link-local / metadata addresses.  Size and time limits everywhere.
Only GET requests are issued and no payloads are sent (passive, non-intrusive).  Audit sites you own
or are authorised to test.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import json

import requests

from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended, severity_counts_from
from backend.rag.enrich import kev_matches_for, kev_prompt_block
from backend.scanners.openapi_auditor import OpenAPIAuditor

UA = {"User-Agent": "CyberGuard-AI/2.0 (+passive security audit)"}
MAX_BODY = 2 * 1024 * 1024
SPEC_PATHS = ["/openapi.json", "/swagger.json", "/openapi.yaml", "/openapi.yml", "/api/openapi.json", "/api/swagger.json", "/v3/api-docs", "/v2/api-docs",
              "/api-docs", "/swagger/v1/swagger.json", "/docs/openapi.json", "/api/v1/openapi.json", "/.well-known/openapi.json"]
GITHUB_HOSTS = {"github.com", "www.github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gist.github.com", "codeload.github.com"}


class AuditError(ValueError):
    pass


def _assert_public(host: str, allow_private: bool = False) -> None:
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise AuditError(f"cannot resolve host '{host}'") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise AuditError(f"refusing to contact non-public address {ip} (SSRF protection)")


def _validate(url: str, allow_private: bool = False) -> str:
    u = urlparse((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise AuditError("URL must start with http:// or https://")
    if u.username or u.password:
        raise AuditError("credentials in URLs are not allowed")
    _assert_public(u.hostname, allow_private)
    return u.geturl()


def _get(url: str, allow_private: bool = False, timeout: float = 10.0, max_hops: int = 5, stream_cap: int = MAX_BODY) -> tuple[requests.Response, bytes, list[str]]:
    chain: list[str] = []
    for _ in range(max_hops + 1):
        url = _validate(url, allow_private)
        chain.append(url)
        r = requests.get(url, headers=UA, timeout=timeout, allow_redirects=False, stream=True)
        if r.is_redirect or r.is_permanent_redirect:
            nxt = r.headers.get("Location")
            r.close()
            if not nxt:
                break
            url = urljoin(url, nxt)
            continue
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) >= stream_cap:
                break
        r.close()
        return r, body, chain
    raise AuditError("too many redirects")


# --------------------------------------------------------------------------- analysis
def _hdr(h: dict, name: str) -> Optional[str]:
    return h.get(name.lower())


def analyze_headers(headers: dict[str, str], https: bool, set_cookies: list[str]) -> list[dict]:
    h = {k.lower(): v for k, v in headers.items()}
    out: list[dict] = []

    def add(sev: str, title: str, detail: str, fix: str, ok: bool = False, header: str = "") -> None:
        out.append({"severity": "PASS" if ok else sev, "title": title, "detail": detail, "fix": fix, "header": header})
    hsts = _hdr(h, "strict-transport-security")
    if https:
        if not hsts:
            add("HIGH", "HSTS missing", "Browsers may be downgraded to HTTP (SSL stripping).", "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", header="Strict-Transport-Security")
        else:
            age = re.search(r"max-age=(\d+)", hsts)
            weak = not age or int(age.group(1)) < 15552000
            add("MEDIUM", "HSTS max-age too short or malformed" if weak else "HSTS present", hsts, "max-age should be >= 15552000 (180 days), ideally 31536000 with includeSubDomains",
                ok=not weak, header="Strict-Transport-Security")
    else:
        add("HIGH", "Site served over plain HTTP", "No transport encryption.", "Serve everything over HTTPS and redirect HTTP -> HTTPS.", header="(scheme)")
    csp = _hdr(h, "content-security-policy")
    if not csp:
        add("HIGH", "Content-Security-Policy missing", "No second line of defence against XSS.", "Start with: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'", header="Content-Security-Policy")
    else:
        bad = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
        wild = re.search(r"(?:script-src|default-src)[^;]*\s(?:\*|https?:)(?:\s|;|$)", csp)
        add("MEDIUM", "CSP weakened" if (bad or wild) else "CSP present", csp[:200] + ("  [weak: " + ", ".join(bad + (["wildcard source"] if wild else [])) + "]" if (bad or wild) else ""),
            "Remove 'unsafe-inline'/'unsafe-eval' (use nonces or hashes) and wildcard sources.", ok=not (bad or wild), header="Content-Security-Policy")
    xfo = _hdr(h, "x-frame-options")
    fa = bool(csp and "frame-ancestors" in csp)
    add("MEDIUM", "Clickjacking protection missing" if not (xfo or fa) else "Clickjacking protection present", xfo or ("CSP frame-ancestors" if fa else "neither X-Frame-Options nor frame-ancestors"),
        "X-Frame-Options: DENY (or CSP frame-ancestors 'none')", ok=bool(xfo or fa), header="X-Frame-Options")
    xcto = _hdr(h, "x-content-type-options")
    add("LOW", "X-Content-Type-Options missing" if (xcto or "").lower() != "nosniff" else "X-Content-Type-Options: nosniff", xcto or "absent", "X-Content-Type-Options: nosniff",
        ok=(xcto or "").lower() == "nosniff", header="X-Content-Type-Options")
    rp = _hdr(h, "referrer-policy")
    add("LOW", "Referrer-Policy missing" if not rp else "Referrer-Policy present", rp or "absent", "Referrer-Policy: strict-origin-when-cross-origin", ok=bool(rp), header="Referrer-Policy")
    pp = _hdr(h, "permissions-policy")
    add("LOW", "Permissions-Policy missing" if not pp else "Permissions-Policy present", pp or "absent", "Permissions-Policy: camera=(), microphone=(), geolocation=()", ok=bool(pp), header="Permissions-Policy")
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        v = _hdr(h, name)
        if v:
            versioned = bool(re.search(r"\d+\.\d+", v))
            add("MEDIUM" if versioned else "LOW", f"Technology leak: {name}: {v}", "Reveals software" + (" and exact version (targeted exploits)." if versioned else "."),
                "Remove or genericise the header (e.g. nginx `server_tokens off;`, Express `app.disable('x-powered-by')`).", header=name)
    acao, acac = _hdr(h, "access-control-allow-origin"), _hdr(h, "access-control-allow-credentials")
    if acao == "*" and (acac or "").lower() == "true":
        add("HIGH", "CORS: wildcard origin with credentials", "Invalid/dangerous combination.", "Reflect only allow-listed origins.", header="Access-Control-Allow-Origin")
    elif acao == "*":
        add("LOW", "CORS: wildcard origin", "Any site can read public responses.", "Restrict to known origins if the API is not meant to be public.", header="Access-Control-Allow-Origin")
    for c in set_cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        miss = [f for f, ok in (("Secure", "secure" in low and https or not https), ("HttpOnly", "httponly" in low), ("SameSite", "samesite" in low)) if not ok]
        if miss:
            add("MEDIUM" if any(m != "SameSite" for m in miss) else "LOW", f"Cookie '{name}' missing {', '.join(miss)}", c[:120], "Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax", header="Set-Cookie")
    return out


def header_score(items: list[dict]) -> tuple[int, str]:
    w = {"CRITICAL": 25, "HIGH": 18, "MEDIUM": 8, "LOW": 3}
    pen = sum(w.get(i["severity"], 0) for i in items)
    score = max(0, 100 - pen)
    return score, "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def tls_info(host: str, port: int = 443, allow_private: bool = False, timeout: float = 8.0) -> dict[str, Any]:
    _assert_public(host, allow_private)
    info: dict[str, Any] = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                info.update({"valid_chain": True, "protocol": s.version(), "cipher": s.cipher()[0] if s.cipher() else None})
                if cert:
                    na = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    info.update({"issuer": ", ".join("=".join(x) for r in cert.get("issuer", ()) for x in r), "subject": ", ".join("=".join(x) for r in cert.get("subject", ()) for x in r),
                                 "expires": na.isoformat(), "days_left": (na - datetime.now(timezone.utc)).days,
                                 "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10]})
        findings = []
        if info.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append("Deprecated protocol negotiated")
        if info.get("days_left") is not None and info["days_left"] < 14:
            findings.append(f"Certificate expires in {info['days_left']} days")
        info["findings"] = findings
    except ssl.SSLCertVerificationError as exc:
        info.update({"valid_chain": False, "error": f"certificate verification failed: {exc.verify_message or exc}", "findings": ["Invalid or untrusted certificate"]})
    except (OSError, ssl.SSLError) as exc:
        info.update({"valid_chain": None, "error": f"TLS connection failed: {type(exc).__name__}: {str(exc)[:120]}", "findings": []})
    return info


FINGERPRINTS: list[tuple[str, str, str]] = [
    ("Next.js", r"/_next/static|__NEXT_DATA__|id=\"__next\"", "body"), ("React", r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|react(?:\.production|-dom)(?:\.min)?\.js|id=\"root\"", "body"),
    ("Vue.js", r"data-v-[0-9a-f]{6,}|vue(?:\.runtime)?(?:\.min)?\.js|__vue__|id=\"app\"", "body"), ("Nuxt", r"/_nuxt/|__NUXT__", "body"),
    ("Angular", r"ng-version=\"([\d.]+)\"|<app-root", "body"), ("jQuery", r"jquery(?:-([\d.]+))?(?:\.min)?\.js", "body"), ("Bootstrap", r"bootstrap(?:\.min)?\.(?:css|js)", "body"),
    ("WordPress", r"/wp-content/|/wp-includes/|<meta name=\"generator\" content=\"WordPress ([\d.]+)", "body"), ("Svelte/SvelteKit", r"/_app/immutable|svelte-", "body"),
    ("Vite", r"/@vite/client|/assets/index-[A-Za-z0-9_-]+\.js", "body"), ("Google Tag Manager", r"googletagmanager\.com/gtm\.js", "body"),
    ("Cloudflare", r"cloudflare", "hdr"), ("nginx", r"nginx", "hdr"), ("Apache", r"apache", "hdr"), ("Express", r"express", "hdr"), ("Vercel", r"vercel", "hdr"),
]


def fingerprint(body: str, headers: dict[str, str]) -> list[dict]:
    hdr = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
    out = []
    for name, pat, where in FINGERPRINTS:
        m = re.search(pat, body if where == "body" else hdr, re.I)
        if m:
            ver = next((g for g in m.groups() if g), None) if m.groups() else None
            out.append({"technology": name, "version": ver, "evidence": where})
    return out


def probe_specs(base: str, allow_private: bool = False) -> list[dict]:
    found = []
    root = f"{urlparse(base).scheme}://{urlparse(base).netloc}"
    prefix = re.sub(r"/[^/]*$", "", urlparse(base).path).rstrip("/")          # also try next to the page, e.g. /api/v3/openapi.json
    paths = list(SPEC_PATHS) + ([prefix + p for p in ("/openapi.json", "/swagger.json")] if prefix else [])
    for path in paths:
        try:
            r, body, _ = _get(root + path, allow_private, timeout=6, stream_cap=MAX_BODY)
        except (AuditError, requests.RequestException):
            continue
        if r.status_code != 200 or not body:
            continue
        text = body.decode("utf-8", "replace")
        if re.search(r'"(?:openapi|swagger)"\s*:|^\s*(?:openapi|swagger)\s*:', text[:5000], re.M):
            found.append({"path": path, "url": root + path, "status": r.status_code, "bytes": len(body), "text": text})
            break
    return found



# --------------------------------------------------------------------------- passive artifact extraction
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.I)
ATTR_RE = re.compile('([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))')
SCRIPT_SRC_RE = re.compile('<script\\b[^>]*\\bsrc\\s*=\\s*["\']([^"\']+)["\']', re.I)
SCRIPT_BODY_RE = re.compile(r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.I | re.S)
META_TAG_RE = re.compile(r"<meta\b([^>]*)>", re.I)
HEAD_RE = re.compile(r"<head\b[^>]*>(.*?)</head>", re.I | re.S)
ENDPOINT_RE = re.compile(
    "(?:fetch|axios(?:\\.\\w+)?|\\$\\.(?:get|post|ajax))\\s*\\(\\s*[`'\"]([^`'\"\\s]{1,300})[`'\"]"
    "|\\bopen\\s*\\(\\s*[`'\"]\\w+[`'\"]\\s*,\\s*[`'\"]([^`'\"\\s]{1,300})[`'\"]"
    "|[`'\"](/(?:api|v\\d+|graphql|rest)/[^`'\"\\s<>]{1,300})[`'\"]", re.I)


def _attrs(tag: str) -> dict[str, str]:
    return {m.group(1).lower(): (m.group(2) or m.group(3) or m.group(4) or "") for m in ATTR_RE.finditer(tag)}


def extract_forms(html: str) -> list[dict]:
    forms = []
    for m in FORM_RE.finditer(html):
        attrs = _attrs(m.group(1))
        inputs = []
        for im in INPUT_RE.finditer(m.group(2)):
            ia = _attrs(im.group(1))
            if ia.get("name"):
                inputs.append({"name": ia["name"], "type": ia.get("type", "text"), "required": "required" in im.group(1).lower()})
        forms.append({"action": attrs.get("action", ""), "method": (attrs.get("method") or "GET").upper(), "inputs": inputs[:20]})
        if len(forms) >= 15:
            break
    return forms


def extract_script_endpoints(html: str, base_url: str) -> dict[str, list[str]]:
    srcs = []
    for m in SCRIPT_SRC_RE.finditer(html):
        srcs.append(urljoin(base_url, m.group(1)))
        if len(srcs) >= 40:
            break
    endpoints: set[str] = set()
    for body_m in SCRIPT_BODY_RE.finditer(html):
        for em in ENDPOINT_RE.finditer(body_m.group(1)):
            ep = next((g for g in em.groups() if g), None)
            if ep:
                endpoints.add(ep[:200])
            if len(endpoints) >= 40:
                break
    for em in ENDPOINT_RE.finditer(html):
        ep = next((g for g in em.groups() if g), None)
        if ep:
            endpoints.add(ep[:200])
        if len(endpoints) >= 40:
            break
    return {"script_srcs": srcs, "endpoints": sorted(endpoints)[:40]}


def extract_meta_tags(html: str) -> list[dict]:
    """Real <meta> tags (name/content, http-equiv, charset) - e.g. a meta CSP, a generator tag that fingerprints
    the CMS/framework version, or a robots/referrer policy tag - concrete DOM context beyond HTTP headers."""
    out = []
    for m in META_TAG_RE.finditer(html):
        a = _attrs(m.group(1))
        if a.get("name") or a.get("http-equiv") or a.get("charset"):
            out.append({k: v for k, v in a.items() if k in ("name", "content", "http-equiv", "charset", "property")})
        if len(out) >= 30:
            break
    return out


def extract_inline_scripts(html: str, max_scripts: int = 8, max_len: int = 1200) -> list[str]:
    """Raw (truncated) bodies of inline <script> blocks - not just the endpoints regex-derived from them - so
    the LLM can read the real client-side logic (DOM sinks, business logic, inline secrets) itself."""
    out = []
    for m in SCRIPT_BODY_RE.finditer(html):
        body = m.group(1).strip()
        if body:
            out.append(body[:max_len])
        if len(out) >= max_scripts:
            break
    return out


def extract_dom_snippet(html: str, max_len: int = 3000) -> str:
    """A real raw HTML DOM excerpt (the <head> block when present, else the document start) - concrete markup
    for the LLM to inspect directly rather than only derived summaries."""
    m = HEAD_RE.search(html)
    snippet = m.group(0) if m else html
    return snippet[:max_len]


def extract_artifacts(html: str, final_url: str, headers: dict[str, str], cookies: list[str]) -> dict[str, Any]:
    scr = extract_script_endpoints(html, final_url)
    return {"forms": extract_forms(html), "script_srcs": scr["script_srcs"], "discovered_endpoints": scr["endpoints"],
            "cookie_names": sorted({c.split("=", 1)[0].strip() for c in cookies}),
            "meta_tags": extract_meta_tags(html), "inline_scripts": extract_inline_scripts(html),
            "dom_snippet": extract_dom_snippet(html),
            "notable_headers": {k: v for k, v in headers.items() if k.lower() in
                                ("server", "x-powered-by", "content-security-policy", "access-control-allow-origin", "strict-transport-security")}}


AI_WEBSITE_SYSTEM = (
    "You are a senior application security architect reviewing a live website's passively-collected artifacts: its HTTP security header findings, "
    "TLS status, detected technology stack, real forms/script-endpoints extracted from its HTML (field names, methods, discovered API-looking URLs), "
    "its real <meta> tags, a raw HTML DOM snippet, and the raw bodies of its inline <script> blocks. Read the DOM snippet and inline scripts yourself - "
    "do not limit yourself to the header/endpoint summaries; look for real DOM sinks (innerHTML, document.write, eval), hardcoded secrets or tokens in "
    "inline scripts, and meta tags that fingerprint the stack/version. No OpenAPI specification was found for this site. Go beyond generic header "
    "advice: reason about what each discovered form or endpoint is likely "
    "FOR (login, search, checkout, profile update...) given its field names and method, and what business-logic or auth risk that implies if the "
    "header/TLS findings are also true (e.g. a login form served without CSRF-looking fields over a site missing CSP could enable credential-stealing "
    "XSS attacks). Reply with ONE JSON object with keys: summary (string: a specific, site-tailored diagnosis, not generic advice), "
    "business_logic_risks (array of short strings, each tied to an actual discovered form/endpoint/field name), "
    "attack_narrative (string: how the findings could realistically be chained), priority_fixes (array of short imperative strings, ordered), "
    "confidence (low|medium|high). Never invent a form, field or endpoint that is not in the data given."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _offline_website_report(audit: dict, artifacts: dict, kev: list[dict]) -> dict[str, Any]:
    top = sorted([c for c in audit["header_checks"] if c["severity"] not in ("PASS",)],
                key=lambda c: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(c["severity"], 4))[:5]
    risks = [f"{f['method']} {f['action'] or '(same page)'}: form with field(s) {', '.join(i['name'] for i in f['inputs'][:6]) or '(none)'}"
             for f in artifacts["forms"]]
    narrative = (f"Offline rule-based synthesis (no AI key configured): header grade {audit['header_grade']} ({audit['header_score']}/100), "
                f"{len(artifacts['forms'])} form(s) and {len(artifacts['discovered_endpoints'])} script-referenced endpoint(s) found. "
                "Highest-priority header issues: " + "; ".join(c["title"] for c in top) + ". "
                + ("Add a Gemini/Groq API key for a tailored business-logic and attack-chain narrative." if top or risks else ""))
    fixes = [c["fix"] for c in top if c.get("fix")]
    if kev:
        fixes.append(f"{len(kev)} related CVE(s) are in the CISA KEV catalog (actively exploited): " + ", ".join(m["cve_id"] for m in kev[:5]))
    dashboard = default_extended(severity_counts_from(audit["header_checks"]), [c["title"] for c in audit["header_checks"]] + [audit["header_grade"]], len(kev))
    return {"ai_used": False, "summary": narrative, "business_logic_risks": risks or ["No forms discovered to analyse for business logic."],
            "attack_narrative": narrative, "priority_fixes": fixes or ["No actionable header findings."], "confidence": "low",
            "meta": {"provider": "offline", "model": "template"}, "kev_matches": kev, "dashboard": dashboard}


def ai_website_report(audit: dict, artifacts: dict, kev: list[dict], engine: Any = None, provider: str = "auto") -> dict[str, Any]:
    """Bespoke, site-specific business-logic & attack-chain report built from passively-collected artifacts (no OpenAPI spec)."""
    if engine is not None and provider != "offline":
        payload = {"url": audit["final_url"], "header_grade": audit["header_grade"], "header_score": audit["header_score"],
                  "header_findings": [{k: c[k] for k in ("severity", "title", "detail") if k in c} for c in audit["header_checks"]][:20],
                  "tls": {k: audit["tls"].get(k) for k in ("valid_chain", "protocol", "days_left")}, "technologies": audit["technologies"],
                  "forms": artifacts["forms"], "discovered_endpoints": artifacts["discovered_endpoints"], "cookie_names": artifacts["cookie_names"],
                  "meta_tags": artifacts.get("meta_tags", [])}
        prompt = json.dumps(payload, default=str)[:28000]
        if artifacts.get("dom_snippet"):
            prompt += "\n\nRAW HTML DOM SNIPPET (<head> or document start, truncated):\n```html\n" + artifacts["dom_snippet"] + "\n```"
        if artifacts.get("inline_scripts"):
            prompt += "\n\nINLINE <script> BLOCKS (raw, truncated):\n" + "\n---\n".join(artifacts["inline_scripts"])
        prompt += kev_prompt_block(kev)
        try:
            data, meta = engine.complete_json(AI_WEBSITE_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("summary"), str) and data["summary"].strip():
            fallback_dash = default_extended(severity_counts_from(audit["header_checks"]), [c["title"] for c in audit["header_checks"]] + [audit["header_grade"]], len(kev))
            return {"ai_used": True, "summary": data["summary"], "business_logic_risks": [str(x) for x in data.get("business_logic_risks", [])][:20],
                    "attack_narrative": data.get("attack_narrative", ""), "priority_fixes": [str(x) for x in data.get("priority_fixes", [])][:20],
                    "confidence": data.get("confidence", "medium"), "meta": meta, "kev_matches": kev,
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    return _offline_website_report(audit, artifacts, kev)


LEGAL_GATE = ("Active Red-Team Playbook mode requires explicit legal authorization: confirm \"I have authorization to test this target\" before using it.")


def generate_manual_playbook(audit: dict, artifacts: dict, spec_report: Optional[dict] = None) -> dict[str, Any]:
    """Deterministic, read-only manual-pentest checklist tailored to the exact forms/endpoints/headers discovered.
    Every command is GET/OPTIONS/HEAD only - no payload is ever injected and nothing is executed automatically here;
    these are instructions for a human tester (curl / Burp Suite) who already has authorization."""
    base = f"{urlparse(audit['final_url']).scheme}://{urlparse(audit['final_url']).netloc}"
    steps: list[dict] = []
    sensitive_paths = ["/.env", "/.git/config", "/admin", "/actuator/health", "/wp-login.php", "/.well-known/security.txt", "/server-status", "/debug"]
    for p in sensitive_paths:
        steps.append({"title": f"Check for exposed {p}", "category": "Sensitive exposure",
                     "curl": f"curl -sS -o /dev/null -w '%{{http_code}}\\n' {base}{p}",
                     "burp": f"Send {base}{p} to Repeater, issue a GET, and confirm the response is a genuine 404/403 (not a soft-404 returning 200 with content).",
                     "what_to_look_for": "HTTP 200 with real file/config content, or a directory listing, indicates exposure."})
    for ep in artifacts.get("discovered_endpoints", [])[:15]:
        url = urljoin(base, ep)
        steps.append({"title": f"Verify auth is enforced on {ep}", "category": "Broken access control",
                     "curl": f"curl -sS -i {url}",
                     "burp": f"Send a request to {url} with no Authorization header/cookie in Repeater and confirm you get 401/403, not 200 with data.",
                     "what_to_look_for": "A 200 response containing data without any credentials means the endpoint is unauthenticated."})
    for i, form in enumerate(artifacts.get("forms", [])[:10], 1):
        action = urljoin(base, form["action"]) if form["action"] else audit["final_url"]
        names = [inp["name"] for inp in form["inputs"]]
        steps.append({"title": f"Review form #{i} ({form['method']} {form['action'] or '(same page)'}) for CSRF/validation", "category": "Form / input validation",
                     "curl": f"curl -sS -i -X OPTIONS {action}",
                     "burp": f"Submit form #{i} normally through the browser with Burp's proxy on, then in Repeater remove any CSRF-token field "
                             f"(fields seen: {', '.join(names) or 'none'}) and resend - a successful response without it is a CSRF gap.",
                     "what_to_look_for": "Form accepted without a valid anti-CSRF token, or without server-side re-validation of each field."})
    for m in ("OPTIONS", "TRACE"):
        steps.append({"title": f"HTTP {m} method check", "category": "HTTP method tampering",
                     "curl": f"curl -sS -i -X {m} {base}/",
                     "burp": f"In Repeater, change the request method to {m} against {base}/ and inspect the response Allow header / echoed body.",
                     "what_to_look_for": "TRACE returning the raw request body (Cross-Site Tracing); OPTIONS revealing undocumented verbs on a sensitive path."})
    if spec_report:
        for f in spec_report["findings"][:10]:
            if f.get("path"):
                steps.append({"title": f"Verify OpenAPI finding manually: {f['title']}", "category": f["category"],
                             "curl": f"curl -sS -i -X {f['method'] or 'GET'} {urljoin(base, f['path'])}",
                             "burp": f"Send {f['method'] or 'GET'} {f['path']} to Repeater and manually confirm: {f['description'][:160]}",
                             "what_to_look_for": f["fix"]})
    return {"disclaimer": "STRICTLY READ-ONLY: every command here is GET/OPTIONS/HEAD and injects no payload. Use only against systems you are "
                          "explicitly authorized to test. This checklist is for a human to run manually (or paste into Burp Suite); "
                          "CyberGuard AI does not execute any of it.",
            "target": base, "step_count": len(steps), "steps": steps[:60]}


def audit_url(url: str, allow_private: bool = False, run_openapi: bool = True, ai: bool = False, engine: Any = None,
              provider: str = "auto", mode: str = "passive", authorized: bool = False) -> dict[str, Any]:
    if mode not in ("passive", "playbook"):
        raise AuditError("mode must be 'passive' or 'playbook'")
    if mode == "playbook" and not authorized:
        raise AuditError(LEGAL_GATE)
    t0 = time.time()
    url = _validate(url, allow_private)
    try:
        r, body, chain = _get(url, allow_private)
    except requests.RequestException as exc:
        raise AuditError(f"could not fetch {url}: {type(exc).__name__}: {str(exc)[:120]}") from exc
    final = chain[-1]
    parsed = urlparse(final)
    https = parsed.scheme == "https"
    headers = dict(r.headers)
    raw_cookies = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else ([headers["Set-Cookie"]] if "Set-Cookie" in headers else [])
    items = analyze_headers(headers, https, raw_cookies)
    score, grade = header_score(items)
    text = body.decode("utf-8", "replace")
    if r.status_code == 200 and len(chain) > 1 and chain[0].startswith("http://") and https:
        items.append({"severity": "PASS", "title": "HTTP redirects to HTTPS", "detail": " -> ".join(chain[:3]), "fix": "", "header": "(redirect)"})
    tls = tls_info(parsed.hostname, parsed.port or 443, allow_private) if https else {"valid_chain": None, "error": "not an HTTPS URL", "findings": ["No TLS"]}
    specs = []
    if r.status_code == 200 and re.search(r'"(?:openapi|swagger)"\s*:|^\s*(?:openapi|swagger)\s*:', text[:5000], re.M):
        # the URL itself IS an OpenAPI/Swagger document (e.g. https://host/api/v3/openapi.json)
        specs = [{"path": parsed.path or "/", "url": final, "status": r.status_code, "bytes": len(body), "text": text}]
    if not specs:
        specs = probe_specs(final, allow_private)
    technologies = fingerprint(text, headers)
    artifacts = extract_artifacts(text, final, headers, raw_cookies)
    kev_terms = [t["technology"] for t in technologies] + [c["title"] for c in items if c["severity"] != "PASS"][:6]
    kev = kev_matches_for(kev_terms, limit=8)
    audit: dict[str, Any] = {"url": url, "final_url": final, "redirect_chain": chain, "status": r.status_code, "elapsed_s": round(time.time() - t0, 2),
                             "header_score": score, "header_grade": grade, "header_checks": items, "tls": tls, "technologies": technologies,
                             "title": (re.search(r"<title[^>]*>([^<]{1,120})", text, re.I) or [None, None])[1], "artifacts": artifacts, "kev_matches": kev,
                             "disclaimer": "Passive audit (GET only). Only audit systems you own or are authorised to test."}
    spec_report, spec_info = None, None
    if specs:
        spec_info = dict(specs[0])          # includes the raw spec text so the dashboard can load it
        if run_openapi:
            try:
                spec_report = OpenAPIAuditor().audit(specs[0]["text"], ai=ai, engine=engine, provider=provider, site_artifacts=artifacts if ai else None)
            except Exception as exc:
                spec_info["audit_error"] = str(exc)[:200]
    audit["api_spec"], audit["openapi_report"] = spec_info, spec_report
    if ai:
        audit["ai_threat_report"] = spec_report["ai_threat_report"] if spec_report else ai_website_report(audit, artifacts, kev, engine, provider)
    if mode == "playbook":
        audit["manual_playbook"] = generate_manual_playbook(audit, artifacts, spec_report)
    return audit


# --------------------------------------------------------------------------- GitHub
def fetch_github(url: str, max_bytes: int = 25 * 1024 * 1024, timeout: float = 30.0) -> dict[str, Any]:
    """Return {kind: 'file'|'repo', filename, data, source_url}.  Only GitHub hosts are contacted."""
    u = urlparse((url or "").strip())
    if u.scheme != "https" or (u.hostname or "").lower() not in GITHUB_HOSTS:
        raise AuditError("only https://github.com, raw.githubusercontent.com and gist URLs are supported here")
    host, parts = u.hostname.lower(), [p for p in u.path.split("/") if p]
    if host == "raw.githubusercontent.com" or host == "gist.githubusercontent.com":
        target, kind = u.geturl(), "file"
    elif host in ("github.com", "www.github.com"):
        if len(parts) >= 5 and parts[2] in ("blob", "raw"):
            target, kind = f"https://raw.githubusercontent.com/{parts[0]}/{parts[1]}/{parts[3]}/{'/'.join(parts[4:])}", "file"
        elif len(parts) >= 2:
            owner, repo = parts[0], re.sub(r"\.git$", "", parts[1])
            ref = parts[3] if len(parts) >= 4 and parts[2] == "tree" else "HEAD"
            if not re.fullmatch(r"[\w.\-]+", owner) or not re.fullmatch(r"[\w.\-]+", repo) or not re.fullmatch(r"[\w.\-/]+", ref):
                raise AuditError("unexpected characters in repository URL")
            target, kind = f"https://codeload.github.com/{owner}/{repo}/zip/{ref}", "repo"
        else:
            raise AuditError("not a file or repository URL")
    else:
        raise AuditError("unsupported GitHub URL")
    try:
        r = requests.get(target, headers=UA, timeout=timeout, stream=True, allow_redirects=True)
    except requests.RequestException as exc:
        raise AuditError(f"download failed: {type(exc).__name__}: {str(exc)[:120]}") from exc
    if urlparse(r.url).hostname not in GITHUB_HOSTS:
        raise AuditError("redirected away from GitHub - refusing")
    if r.status_code != 200:
        raise AuditError(f"GitHub returned HTTP {r.status_code} (private repo, wrong path or rate limit?)")
    data = b""
    for chunk in r.iter_content(65536):
        data += chunk
        if len(data) > max_bytes:
            raise AuditError(f"download exceeds {max_bytes // 1024 // 1024} MB limit")
    name = (parts[1] + ".zip") if kind == "repo" else (u.path.rsplit("/", 1)[-1] or "file")
    return {"kind": kind, "filename": name, "data": data, "source_url": target}
