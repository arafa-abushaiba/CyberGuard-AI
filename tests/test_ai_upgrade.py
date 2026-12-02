"""
Tests for the AI-intelligence + CISA KEV threat-intel upgrade:

  1. AI-powered frontend scanner & auto-healer (Gemini diagnosis + patched source)
  2. AI cross-file attack-chain report for ZIP/folder audits
  3. AI website/OpenAPI threat report + manual (read-only) red-team playbook
  4. AI exploitability & upgrade-priority brief for dependencies
  5. CISA KEV enrichment wired into every scanner

Every feature is exercised twice: once with no AI engine (deterministic offline
fallback) and once with a FakeEngine stub that returns valid JSON, to cover the
`ai_used=True` path without making a real network call.
"""
from __future__ import annotations

import base64
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]


class FakeEngine:
    """Minimal stand-in for HealerEngine: always returns a canned, valid JSON reply."""

    def __init__(self, payload: dict):
        self.payload = payload
        self.calls: list[tuple[str, str, str]] = []

    def complete_json(self, system: str, user: str, preferred: str = "auto"):
        self.calls.append((system, user, preferred))
        return dict(self.payload), {"provider": "gemini", "model": "gemini-3.5-flash-lite", "attempts": [{"provider": "gemini", "status": "ok"}]}


class BrokenEngine:
    def complete_json(self, system, user, preferred="auto"):
        raise RuntimeError("simulated network failure")


# =========================================================================== 1. frontend scanner
def test_frontend_scanner_offline_fallback_has_kev_matches():
    from backend.scanners.frontend_scanner import ai_harden_frontend, scan_frontend
    src = (ROOT / "demo_samples/vulnerable_react.jsx").read_text(encoding="utf-8")
    rep = scan_frontend(src, "vulnerable_react.jsx")
    assert rep["findings"]
    assert isinstance(rep.get("kev_matches"), list)
    ai = ai_harden_frontend(src, "vulnerable_react.jsx", rep, engine=None)
    assert ai["ai_used"] is False
    assert ai["patched_code"] and ai["diagnosis"]
    assert ai["meta"]["provider"] == "offline"


def test_frontend_scanner_ai_used_path():
    from backend.scanners.frontend_scanner import ai_harden_frontend, scan_frontend
    src = (ROOT / "demo_samples/vulnerable_react.jsx").read_text(encoding="utf-8")
    rep = scan_frontend(src, "vulnerable_react.jsx")
    fake = FakeEngine({"diagnosis": "AI found a stored-XSS sink via dangerouslySetInnerHTML and a hardcoded API token.",
                       "changes": ["Escaped dangerouslySetInnerHTML output", "Moved API token to env var"],
                       "patched_code": "// patched\nexport default function App(){return null}", "confidence": "high"})
    ai = ai_harden_frontend(src, "vulnerable_react.jsx", rep, engine=fake, provider="gemini")
    assert ai["ai_used"] is True
    assert ai["confidence"] == "high"
    assert "patched" in ai["patched_code"]
    assert fake.calls, "engine.complete_json should have been invoked"


def test_frontend_scanner_ai_engine_exception_falls_back_offline():
    from backend.scanners.frontend_scanner import ai_harden_frontend, scan_frontend
    src = "const x = <div dangerouslySetInnerHTML={{__html: userInput}} />;"
    rep = scan_frontend(src, "x.jsx")
    ai = ai_harden_frontend(src, "x.jsx", rep, engine=BrokenEngine(), provider="gemini")
    assert ai["ai_used"] is False  # broken engine -> offline fallback, never raises


# =========================================================================== 2. cross-file attack chain
def test_zip_attack_chain_offline_fallback():
    from backend import project_audit
    data = (ROOT / "demo_samples/vulnerable_fullstack_project.zip").read_bytes()
    rep = project_audit.audit_zip(data, "vulnerable_fullstack_project.zip", engine=None, ai=True)
    ac = rep["ai_attack_chain"]
    assert ac["ai_used"] is False
    assert ac["risk_level"] in ("low", "medium", "high", "critical")
    assert isinstance(ac["attack_chains"], list) and ac["attack_chains"]
    assert isinstance(ac.get("kev_matches"), list)


def test_zip_attack_chain_ai_used_path():
    from backend import project_audit
    data = (ROOT / "demo_samples/vulnerable_fullstack_project.zip").read_bytes()
    fake = FakeEngine({"narrative": "Frontend token leak chains into an unauthenticated backend endpoint.",
                       "attack_chains": ["Leaked token in frontend.js -> used against /api/admin with no auth check"],
                       "architectural_remediation": ["Centralize auth middleware", "Rotate leaked tokens"],
                       "risk_level": "critical", "confidence": "high"})
    rep = project_audit.audit_zip(data, "vulnerable_fullstack_project.zip", engine=fake, ai=True, provider="gemini")
    ac = rep["ai_attack_chain"]
    assert ac["ai_used"] is True
    assert ac["risk_level"] == "critical"
    assert fake.calls


# =========================================================================== 3a. binary scanner KEV wiring
from tests.test_upgrade import build_pe  # reuse the shared synthetic-PE builder (never executed)

SAMPLE_PE = build_pe([(".text", b"\x90" * 600, 0x60000020)], strings=b"strcpy\0system\0WinExec\0")


def test_binary_scanner_kev_wiring_and_prompt():
    from backend.scanners.binary_rea_scanner import BinaryREAScanner
    rep = BinaryREAScanner(None).analyze(SAMPLE_PE, "sample.exe", ai=False)
    assert "kev_matches" in rep and isinstance(rep["kev_matches"], list)
    assert "ai_report" in rep  # offline fallback report still produced


def test_binary_scanner_ai_prompt_includes_kev_block(monkeypatch):
    from backend.scanners import binary_rea_scanner as mod
    monkeypatch.setattr(mod, "kev_matches_for", lambda terms, limit=8: [
        {"cve_id": "CVE-2021-44228", "vendor": "Apache", "product": "Log4j", "name": "Log4Shell", "date_added": "2021-12-10",
         "due_date": "2021-12-24", "known_ransomware_use": "Known", "relevance": 0.9, "url": "https://example.com"}])
    rep = mod.BinaryREAScanner(None).analyze(SAMPLE_PE, "sample.exe", ai=False)
    assert rep["kev_matches"][0]["cve_id"] == "CVE-2021-44228"
    assert any("CVE-2021-44228" in r for r in rep["ai_report"]["remediation"])


# =========================================================================== 3b. openapi auditor AI + KEV
SPEC = (ROOT / "demo_samples/vulnerable_openapi.yaml").read_text(encoding="utf-8")


def test_openapi_auditor_offline_ai_threat_report_and_kev():
    from backend.scanners.openapi_auditor import OpenAPIAuditor
    rep = OpenAPIAuditor().audit(SPEC, ai=False)
    assert rep["ai_threat_report"]["ai_used"] is False
    assert isinstance(rep["kev_matches"], list)


def test_openapi_auditor_ai_used_path():
    from backend.scanners.openapi_auditor import OpenAPIAuditor
    fake = FakeEngine({"summary": "This pet-store API exposes BOLA on /pets/{id} allowing cross-tenant data access.",
                       "business_logic_risks": ["Any authenticated user can fetch another user's pet records via /pets/{id}"],
                       "attack_narrative": "An attacker enumerates IDs to exfiltrate all pet records.",
                       "priority_fixes": ["Add per-resource ownership checks"], "confidence": "medium"})
    rep = OpenAPIAuditor().audit(SPEC, ai=True, engine=fake, provider="gemini")
    assert rep["ai_threat_report"]["ai_used"] is True
    assert fake.calls


# =========================================================================== 3c. web auditor artifacts/KEV/AI/playbook
HTML_PAGE = b"""<html><head><title>Demo Shop</title></head><body>
<form action="/login" method="post"><input name="username"><input name="password" type="password" required></form>
<script src="/static/app.js"></script>
<script>fetch("/api/v1/orders/42"); fetch("/api/v1/users/me");</script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "nginx/1.18.0")
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.end_headers()
        self.wfile.write(HTML_PAGE)


@pytest.fixture(scope="module")
def demo_site():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


def test_web_auditor_extracts_artifacts_and_kev(demo_site):
    from backend.scanners.web_auditor import audit_url
    a = audit_url(demo_site, allow_private=True, ai=False)
    assert a["artifacts"]["forms"][0]["action"] == "/login"
    assert "/api/v1/orders/42" in a["artifacts"]["discovered_endpoints"]
    assert isinstance(a["kev_matches"], list)
    assert "ai_threat_report" not in a  # ai=False -> no AI report key at all


def test_web_auditor_ai_report_offline_fallback(demo_site):
    from backend.scanners.web_auditor import audit_url
    a = audit_url(demo_site, allow_private=True, ai=True, engine=None)
    assert a["ai_threat_report"]["ai_used"] is False
    assert a["ai_threat_report"]["business_logic_risks"]


def test_web_auditor_ai_report_ai_used_path(demo_site):
    from backend.scanners.web_auditor import audit_url
    fake = FakeEngine({"summary": "Login form posts credentials without visible CSRF protection alongside a missing CSP.",
                       "business_logic_risks": ["/login accepts username/password with no CSRF token field"],
                       "attack_narrative": "XSS via missing CSP could exfiltrate session cookies set on /login.",
                       "priority_fixes": ["Add CSRF tokens to /login", "Set a strict Content-Security-Policy"], "confidence": "medium"})
    a = audit_url(demo_site, allow_private=True, ai=True, engine=fake, provider="gemini")
    assert a["ai_threat_report"]["ai_used"] is True
    assert fake.calls


def test_web_auditor_playbook_requires_authorization(demo_site):
    from backend.scanners.web_auditor import AuditError, audit_url
    with pytest.raises(AuditError):
        audit_url(demo_site, allow_private=True, mode="playbook", authorized=False)


def test_web_auditor_playbook_is_read_only_and_tailored(demo_site):
    from backend.scanners.web_auditor import audit_url
    a = audit_url(demo_site, allow_private=True, mode="playbook", authorized=True)
    pb = a["manual_playbook"]
    assert pb["step_count"] > 0
    assert "READ-ONLY" in pb["disclaimer"]
    # every curl command must be a safe, non-mutating verb
    for step in pb["steps"]:
        assert all(verb not in step["curl"] for verb in ("-X POST", "-X PUT", "-X DELETE", "-X PATCH"))
    # the login form discovered above must show up as a tailored step
    assert any("/login" in step.get("curl", "") or "/login" in step.get("title", "") for step in pb["steps"])


def test_web_auditor_invalid_mode_rejected(demo_site):
    from backend.scanners.web_auditor import AuditError, audit_url
    with pytest.raises(AuditError):
        audit_url(demo_site, allow_private=True, mode="bogus")


# =========================================================================== 4. dependency exploitability brief
REQS = (ROOT / "demo_samples/vulnerable_requirements.txt").read_text(encoding="utf-8")


def test_osv_exploitability_brief_offline_fallback():
    from backend.scanners.osv_scanner import OSVScanner, ai_exploitability_brief
    rep = OSVScanner().scan_manifests(REQS, None)
    brief = ai_exploitability_brief(rep, engine=None)
    assert brief["ai_used"] is False
    assert brief["priority_order"]


def test_osv_exploitability_brief_ai_used_path():
    from backend.scanners.osv_scanner import OSVScanner, ai_exploitability_brief
    rep = OSVScanner().scan_manifests(REQS, None)
    fake = FakeEngine({"summary": "Flask 0.12 and friends carry remotely exploitable CVEs affecting this web app's request handling.",
                       "priority_order": ["flask==0.12 -> upgrade to 3.1.3: remote code execution risk"],
                       "impact_analysis": ["An outdated Flask exposes the app to known RCE vectors in request parsing."],
                       "upgrade_plan": ["pip install -U flask==3.1.3"], "confidence": "high"})
    brief = ai_exploitability_brief(rep, engine=fake, provider="gemini")
    assert brief["ai_used"] is True
    assert fake.calls


def test_osv_exploitability_brief_no_vulnerable_packages_is_safe():
    from backend.scanners.osv_scanner import ai_exploitability_brief
    rep = {"results": [], "packages_scanned": 0, "vulnerable_packages": 0, "severity_counts": {}, "threat_radar": {}}
    brief = ai_exploitability_brief(rep, engine=None)
    assert brief["ai_used"] is False
    assert brief["priority_order"] == ["No vulnerable packages found."]


# =========================================================================== tools.py / main.py wiring
def test_tools_registry_passes_ai_params_through():
    from backend import tools
    r = tools.call_tool("scan_dependencies", {"requirements_text": REQS, "ai": False})
    assert "ai_exploitability_brief" in r and r["ai_exploitability_brief"]["ai_used"] is False
    r2 = tools.call_tool("audit_openapi", {"spec_text": SPEC, "ai": False})
    assert "ai_threat_report" in r2 and "kev_matches" in r2
    names = {t["name"] for t in tools.TOOLS}
    assert {"scan_dependencies", "audit_openapi", "audit_website"} <= names
    aw = next(t for t in tools.TOOLS if t["name"] == "audit_website")
    assert "mode" in aw["inputSchema"]["properties"] and "authorized" in aw["inputSchema"]["properties"]


@pytest.fixture(scope="module")
def client():
    from backend.main import app
    return TestClient(app)


def test_api_scan_osv_endpoint_includes_ai_brief(client):
    r = client.post("/api/scan/osv", json={"requirements_text": REQS, "ai": False})
    assert r.status_code == 200
    assert r.json()["ai_exploitability_brief"]["ai_used"] is False


def test_api_scan_openapi_endpoint_includes_ai_report(client):
    r = client.post("/api/scan/openapi", json={"spec_text": SPEC, "ai": False})
    assert r.status_code == 200
    body = r.json()
    assert "ai_threat_report" in body and "kev_matches" in body


def test_api_audit_url_playbook_gate_returns_400(client):
    r = client.post("/api/audit/url", json={"url": "https://example.com", "mode": "playbook", "authorized": False})
    assert r.status_code == 400
    assert "authorization" in r.json()["detail"].lower()


def test_api_audit_url_passive_mode_has_artifacts_and_kev(client, monkeypatch):
    from backend.scanners import web_auditor as W
    stub = {"url": "u", "final_url": "https://example.com", "redirect_chain": [], "status": 200, "elapsed_s": 0.1, "header_score": 40,
            "header_grade": "D", "header_checks": [], "tls": {"valid_chain": True, "findings": []}, "technologies": [], "title": "Example",
            "artifacts": {"forms": [], "script_srcs": [], "discovered_endpoints": [], "cookie_names": [], "notable_headers": {}},
            "kev_matches": [], "api_spec": None, "openapi_report": None, "disclaimer": "Passive audit (GET only)."}
    monkeypatch.setattr(W, "audit_url", lambda url, **k: stub)
    r = client.post("/api/audit/url", json={"url": "https://example.com", "ai": False})
    assert r.status_code == 200
    body = r.json()
    assert "artifacts" in body and "kev_matches" in body


# =========================================================================== regression: frontend/app.py still parses
def test_dashboard_still_parses_and_has_ai_ui_markers():
    src = (ROOT / "frontend/app.py").read_text(encoding="utf-8")
    compile(src, "frontend/app.py", "exec")
    for marker in ("diagnosis", "AI Cross-File", "Red-Team Playbook", "Passive Recon", "Exploitability", "manual_playbook", "ai_threat_report"):
        assert marker in src, f"missing UI marker: {marker}"
