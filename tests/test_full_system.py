"""
Full-system tests for Phases 2-4: rule patcher, formal verifier (Z3 + sandbox), OpenAPI auditor,
threat-intel RAG, MCP server, API endpoints, Streamlit dashboard and the one-click launcher.
No API key and no internet access are needed: every network path has a tested offline fallback.
"""
from __future__ import annotations

import asyncio
import copy
import gzip
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo_samples"
CODE = (DEMO / "vulnerable_app.py").read_text(encoding="utf-8")
SPEC = (DEMO / "vulnerable_openapi.yaml").read_text(encoding="utf-8")
REQS = (DEMO / "vulnerable_requirements.txt").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def client():
    from backend.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    """Tests never use a real LLM key: they exercise the deterministic offline engine."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)


# =========================================================================== demo samples
def test_demo_samples_exist_and_parse():
    import ast
    ast.parse(CODE)
    assert len([l for l in REQS.splitlines() if "==" in l]) >= 10
    assert "openapi" in SPEC


# =========================================================================== SAST (pure ast)
def test_sast_is_pure_ast_and_finds_all_demo_vulns():
    from backend.scanners.sast_scanner import SASTScanner
    s = SASTScanner()
    assert getattr(s, "use_semgrep", False) is False
    found = [f for f in s.scan_source(CODE, "vulnerable_app.py") if not f.suppressed]
    assert len(found) == 15
    assert len({f.rule_id for f in found}) >= 7
    src = (ROOT / "backend/scanners/sast_scanner.py").read_text(encoding="utf-8")
    assert "import semgrep" not in src and "shutil.which(\"semgrep\")" not in src


# =========================================================================== rule patcher
def test_rule_patcher_fixes_everything_and_is_idempotent():
    from backend.agents.rule_patcher import RulePatcher
    from backend.scanners.sast_scanner import SASTScanner
    import ast
    r = RulePatcher().patch(CODE, "vulnerable_app.py")
    ast.parse(r.patched_code)
    assert not r.unresolved
    assert [f for f in SASTScanner().scan_source(r.patched_code, "x.py") if not f.suppressed] == []
    r2 = RulePatcher().patch(r.patched_code, "x.py")
    assert r2.patched_code == r.patched_code


# =========================================================================== formal verifier
@pytest.fixture(scope="module")
def verified():
    from backend.agents.healer import HealerEngine
    from backend.verifier.formal_verifier import FormalVerifier
    os.environ["GEMINI_API_KEY"] = os.environ["GROQ_API_KEY"] = ""
    return FormalVerifier().heal_and_verify(CODE, HealerEngine(), "vulnerable_app.py")


def test_verifier_proves_the_patch(verified):
    cert = verified["certificate"]
    assert cert["verdict"] == "VERIFIED"
    assert verified["baseline"]["sast_findings"] == 15
    assert verified["baseline"]["exploits_succeeded"] >= 10
    assert verified["baseline"]["z3_refuted"] >= 10
    assert cert["sandbox"]["after"]["exploits_succeeded"] == 0
    assert cert["z3"]["refuted"] == 0 and cert["z3"]["proved"] == cert["z3"]["total"] > 20
    assert cert["sast"]["findings_after"] == 0
    assert "z3" in cert["z3"]["solver"].lower()
    assert len(cert["certificate_hash"]) == 64 and len(cert["original_sha256"]) == 64
    assert len(verified["iterations"]) <= 3


def test_certificate_seal_detects_tampering(verified):
    from backend.verifier.formal_verifier import verify_certificate
    cert = copy.deepcopy(verified["certificate"])
    assert verify_certificate(cert) is True
    cert["verdict"] = "FAILED"
    assert verify_certificate(cert) is False
    cert2 = copy.deepcopy(verified["certificate"])
    cert2["patched_sha256"] = "0" * 64
    assert verify_certificate(cert2) is False


def test_verifier_rejects_unpatched_code_with_witness():
    from backend.verifier.formal_verifier import FormalVerifier
    cert = FormalVerifier().verify(CODE, CODE, "vulnerable_app.py")
    assert cert.verdict == "FAILED"
    assert cert.z3["refuted"] > 0 and cert.sandbox["after"]["exploits_succeeded"] > 0


def test_self_correction_loop_feeds_back_and_converges():
    """Iteration 1 returns a useless patch; the verifier's feedback must reach iteration 2."""
    from backend.agents.rule_patcher import RulePatcher
    from backend.verifier.formal_verifier import FormalVerifier
    good = RulePatcher().patch(CODE, "vulnerable_app.py").patched_code
    calls = []

    class FakeHealer:
        def heal(self, code, filename="x.py", provider="auto", description=None, feedback=None, findings=None, **k):
            calls.append(feedback)
            out = CODE if len(calls) == 1 else good
            return {"patched_code": out, "meta": {"provider": "fake", "model": "fake-1"}, "unified_diff": "",
                    "vulnerability_analysis": "", "security_explanation": "", "diff_summary": ""}

    res = FormalVerifier().heal_and_verify(CODE, FakeHealer(), "vulnerable_app.py", max_iterations=3)
    assert len(calls) == 2 and calls[0] is None and calls[1]
    assert [i["verdict"] for i in res["iterations"]] == ["FAILED", "VERIFIED"]
    assert res["certificate"]["verdict"] == "VERIFIED"


def test_self_correction_stops_after_three_iterations():
    from backend.verifier.formal_verifier import FormalVerifier
    n = []

    class Stubborn:
        def heal(self, code, **k):
            n.append(1)
            return {"patched_code": CODE, "meta": {"provider": "fake", "model": "m"}, "unified_diff": "",
                    "vulnerability_analysis": "", "security_explanation": "", "diff_summary": ""}

    res = FormalVerifier().heal_and_verify(CODE, Stubborn(), "v.py", max_iterations=3)
    assert len(n) == 3 and res["certificate"]["verdict"] == "FAILED"


def test_functional_regression_is_detected():
    from backend.verifier.formal_verifier import FormalVerifier
    src = ('from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n\n'
           '@app.route("/u")\ndef u():\n    n = request.args.get("n", "")\n    c = sqlite3.connect(":memory:")\n'
           '    c.execute("CREATE TABLE t(a)")\n    return str(c.execute(f"SELECT * FROM t WHERE a=\'{n}\'").fetchall())\n')
    broken = src.replace("f\"SELECT * FROM t WHERE a='{n}'\"", '"SELECT * FROM t WHERE a=?", (n,)').replace('return str(', 'return "BROKEN" + str(')
    cert = FormalVerifier().verify(src, broken, "u.py")
    assert cert.verdict != "VERIFIED"                  # a patch that changes behaviour must never earn a clean certificate


def test_syntax_error_is_reported_not_crashed():
    from backend.verifier.formal_verifier import FormalVerifier
    a = FormalVerifier().analyze("def x(:\n", "bad.py")
    assert a["syntax_ok"] is False


def test_sandbox_blocks_network_and_isolates_process(tmp_path):
    """The exploit sandbox must never execute dangerous sinks for real."""
    from backend.verifier.formal_verifier import FormalVerifier
    marker = tmp_path / "pwned.txt"
    code = ('import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n@app.route("/r")\ndef r():\n'
            f'    os.system("touch {marker}; " + request.args.get("c", ""))\n    return "ok"\n')
    FormalVerifier().analyze(code, "evil.py")
    assert not marker.exists()


# =========================================================================== OpenAPI auditor
def test_openapi_auditor_demo_numbers():
    from backend.scanners.openapi_auditor import OpenAPIAuditor
    rep = OpenAPIAuditor().audit(SPEC)
    assert rep["score"] == 9 and rep["grade"] == "F"
    assert rep["hardening"]["score_after"] == 91
    assert len(rep["findings"]) == 34
    cats = " ".join(f["category"] for f in rep["findings"])
    for owasp in ("API1:2023", "API2:2023", "API3:2023", "API4:2023"):
        assert owasp in cats
    assert rep["hardening"]["fixed_spec_yaml"].lstrip().startswith(("openapi", "---", "info", "components", "paths"))


def test_openapi_auditor_accepts_json_and_rejects_garbage():
    from backend.scanners.openapi_auditor import OpenAPIAuditor, SpecError
    spec = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {}}
    assert OpenAPIAuditor().audit(json.dumps(spec))["score"] >= 0
    with pytest.raises(SpecError):
        OpenAPIAuditor().audit("::: not a spec :::")


def test_openapi_hardened_spec_scores_higher_when_re_audited():
    from backend.scanners.openapi_auditor import OpenAPIAuditor
    a = OpenAPIAuditor()
    rep = a.audit(SPEC)
    again = a.audit(rep["hardening"]["fixed_spec"])
    assert again["score"] == rep["hardening"]["score_after"] > rep["score"]


# =========================================================================== threat intel
def test_threat_intel_bundled_fallback_search_and_persistence(tmp_path):
    from backend.rag.threat_intel import ThreatIntel
    ti = ThreatIntel(tmp_path / "chroma", tmp_path / "cache.json", tmp_path / "meta.json", url="http://127.0.0.1:9/none", timeout=1)
    r = ti.refresh(force=True)
    assert r["source"] in ("bundled", "cache") and r["count"] > 1000
    hits = ti.search("log4j remote code execution", 5)
    assert any(h["cve_id"] == "CVE-2021-44228" for h in hits)
    assert ti.lookup(["CVE-2021-44228"])["CVE-2021-44228"]["vendor"]
    assert ti.stats()["count"] == r["count"]
    ti2 = ThreatIntel(tmp_path / "chroma", tmp_path / "cache.json", tmp_path / "meta.json", url="http://127.0.0.1:9/none", timeout=1)
    assert ti2.collection.count() == r["count"]            # persisted on disk, no re-ingest


def test_threat_intel_uses_cache_then_live(tmp_path, monkeypatch):
    from backend.rag import threat_intel as T
    ti = T.ThreatIntel(tmp_path / "c", tmp_path / "cache.json", tmp_path / "m.json", url="http://127.0.0.1:9/x", timeout=1)
    fake = {"catalogVersion": "9.9", "count": 1, "vulnerabilities": [{
        "cveID": "CVE-2099-0001", "vendorProject": "Acme", "product": "Widget", "vulnerabilityName": "Acme Widget RCE",
        "dateAdded": "2099-01-01", "shortDescription": "remote code execution in widget", "requiredAction": "patch",
        "dueDate": "2099-02-01", "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-78"]}]}
    def live():
        ti.cache_file.write_text(json.dumps(fake), encoding="utf-8")      # what a real download does
        return fake
    monkeypatch.setattr(ti, "fetch_live", live)
    r = ti.refresh(force=True)
    assert r["source"] == "live" and r["count"] == 1
    assert ti.search("acme widget", 3)[0]["cve_id"] == "CVE-2099-0001"
    monkeypatch.setattr(ti, "fetch_live", lambda: (_ for _ in ()).throw(OSError("offline")))
    r = ti.refresh(force=True)
    assert r["source"] == "cache" and r["count"] == 1      # live failed -> last real download is reused


def test_threat_intel_radar_flags_actively_exploited(tmp_path):
    from backend.rag.threat_intel import ThreatIntel
    ti = ThreatIntel(tmp_path / "c", tmp_path / "cache.json", tmp_path / "m.json", url="http://127.0.0.1:9/x", timeout=1)
    ti.ensure_ready()
    osv = {"results": [{"name": "log4j", "version": "2.14", "ecosystem": "Maven", "vulnerabilities": [
        {"id": "GHSA-x", "cve_ids": ["CVE-2021-44228"], "recommended_fix": "2.17.1", "cvss_score": 10.0}]}]}
    rad = ti.radar(osv)
    assert rad["actively_exploited"] == 1 and rad["matches"][0]["cve_id"] == "CVE-2021-44228"


def test_bundled_data_files_are_real():
    kev = json.loads(gzip.open(ROOT / "backend/data/kev_snapshot.json.gz").read())
    assert len(kev["vulnerabilities"]) > 1000
    assert any(v["cveID"] == "CVE-2021-44228" for v in kev["vulnerabilities"])


def test_chroma_store_location_is_data_chroma_threat_intel():
    from backend.rag.threat_intel import DEFAULT_DIR
    assert Path(DEFAULT_DIR).as_posix().endswith("data/chroma_threat_intel")


# =========================================================================== API
def test_api_openapi_endpoint(client):
    r = client.post("/api/scan/openapi", json={"spec_text": SPEC})
    assert r.status_code == 200 and r.json()["score"] == 9
    assert client.post("/api/scan/openapi", json={"spec_text": "::: nope"}).status_code in (400, 422)


def test_api_heal_verify_endpoint(client):
    r = client.post("/api/heal-verify", json={"code": CODE, "filename": "vulnerable_app.py", "provider": "auto"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["certificate"]["verdict"] == "VERIFIED"
    chk = client.post("/api/verify/check-certificate", json={"certificate": body["certificate"]})
    assert chk.status_code == 200 and chk.json()["valid"] is True
    bad = copy.deepcopy(body["certificate"]); bad["verdict"] = "FAILED"
    assert client.post("/api/verify/check-certificate", json={"certificate": bad}).json()["valid"] is False


def test_api_heal_verify_rejects_syntax_errors(client):
    assert client.post("/api/heal-verify", json={"code": "def x(:\n"}).status_code == 422


def test_api_verify_endpoint(client):
    r = client.post("/api/verify", json={"original": CODE, "patched": CODE, "filename": "v.py"})
    assert r.status_code == 200 and r.json()["verdict"] == "FAILED"


def test_api_threat_intel_endpoints(client):
    st = client.get("/api/threat-intel/stats").json()
    assert st["count"] > 1000 and st["source"] in ("live", "cache", "bundled")
    s = client.post("/api/threat-intel/search", json={"query": "Microsoft Exchange server", "limit": 5}).json()
    assert s["results"] and "cve_id" in s["results"][0]
    assert client.post("/api/threat-intel/search", json={"query": "x"}).status_code == 422
    rf = client.post("/api/threat-intel/refresh")
    assert rf.status_code == 200 and rf.json()["source"] in ("live", "cache", "bundled")


def test_api_osv_scan_with_offline_fallback(client, monkeypatch):
    """OSV unreachable -> real data from the bundled seed, flagged as offline."""
    import requests
    def boom(*a, **k):
        raise requests.ConnectionError("no network")
    monkeypatch.setattr(requests.Session, "post", boom, raising=False)
    monkeypatch.setattr(requests, "post", boom)
    monkeypatch.setattr(requests.Session, "get", boom, raising=False)
    monkeypatch.setattr(requests, "get", boom)
    r = client.post("/api/scan/osv", json={"requirements_text": REQS})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["packages_scanned"] >= 10 and body["total_vulnerabilities"] > 0
    assert "threat_radar" in body


def test_api_mcp_manifest_and_call(client):
    m = client.get("/api/mcp/manifest").json()
    names = {t["name"] for t in m["tools"]}
    assert {"scan_code", "heal_and_verify", "audit_openapi", "scan_dependencies", "search_threat_intel"} <= names
    assert m["transports"][0]["type"] == "stdio"
    r = client.post("/api/mcp/call", json={"tool": "scan_code", "arguments": {"code": CODE, "filename": "v.py"}})
    assert r.status_code == 200
    assert client.post("/api/mcp/call", json={"tool": "nope", "arguments": {}}).status_code in (400, 404)


def test_api_path_sandbox_still_blocks_traversal(client):
    assert client.post("/api/scan/sast", json={"path": "../../etc"}).status_code == 403


# =========================================================================== MCP over real stdio
def test_mcp_server_over_stdio():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "backend.mcp_server"], cwd=str(ROOT),
                                       env={**os.environ, "GEMINI_API_KEY": "", "GROQ_API_KEY": ""})
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = {t.name for t in (await s.list_tools()).tools}
                res = await s.call_tool("audit_openapi", {"spec_text": SPEC})
                return tools, json.loads(res.content[0].text)

    tools, rep = asyncio.run(asyncio.wait_for(go(), 120))
    assert {"scan_code", "heal_and_verify", "audit_openapi"} <= tools
    assert rep["score"] == 9


# =========================================================================== Streamlit dashboard
def test_dashboard_renders_all_tabs_and_demo_flow():
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=180).run()
    assert not at.exception, [e.value for e in at.exception]
    assert len(at.tabs) == 5
    labels = [b.label for b in at.button]
    for must in ("Vulnerable Flask app", "Vulnerable requirements", "Vulnerable OpenAPI spec", "Load ALL samples"):
        assert any(must in l for l in labels), must
    next(b for b in at.button if "Load ALL" in b.label).click().run()
    assert at.session_state["code_input"] == CODE and "openapi" in at.session_state["spec_input"]
    next(b for b in at.button if "Heal & Formally" in b.label).click().run()
    assert not at.exception, [e.value for e in at.exception]
    assert at.session_state["hv"]["certificate"]["verdict"] == "VERIFIED"
    next(b for b in at.button if "Audit & auto" in b.label).click().run()
    assert at.session_state["oa"]["score"] == 9 and at.session_state["oa"]["hardening"]["score_after"] == 91
    next(b for b in at.button if "Scan dependencies" in b.label).click().run()
    assert not at.exception and at.session_state["osv"]["packages_scanned"] >= 10
    next(r for r in at.radio if "Both / كلاهما" in r.options).set_value("Both / كلاهما").run()
    assert not at.exception


def test_guide_is_bilingual_and_complete():
    from frontend.guide_content import AR, EN, ARCH_DOT
    assert set(EN) == set(AR) and len(EN) >= 12
    assert all(len(v) > 200 for v in EN.values()) and all(len(v) > 200 for v in AR.values())
    assert any("؀" <= ch <= "ۿ" for ch in AR["summary"])
    assert "digraph" in ARCH_DOT


# =========================================================================== launcher & config
def test_launcher_converts_env_config(tmp_path):
    import auto_launch as L
    (tmp_path / "env_config.txt").write_text("# c\nGEMINI_API_KEY=abc123\nGROQ_API_KEY=\n", encoding="utf-8")
    msg = L.convert_env(tmp_path)
    env = L.parse_env(tmp_path / ".env")
    assert env["GEMINI_API_KEY"] == "abc123" and env["GROQ_API_KEY"] == "" and "GEMINI_API_KEY" in msg


def test_launcher_never_erases_an_existing_key(tmp_path):
    import auto_launch as L
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_keep\n", encoding="utf-8")
    (tmp_path / "env_config.txt").write_text("GEMINI_API_KEY=g\nGROQ_API_KEY=\n", encoding="utf-8")
    L.convert_env(tmp_path)
    env = L.parse_env(tmp_path / ".env")
    assert env == {"GEMINI_API_KEY": "g", "GROQ_API_KEY": "gsk_keep"}


def test_launcher_without_env_config_is_graceful(tmp_path):
    import auto_launch as L
    assert "not found" in L.convert_env(tmp_path)


def test_env_config_and_bat_files_are_correct():
    cfg = (ROOT / "env_config.txt").read_text(encoding="utf-8")
    assert "GEMINI_API_KEY=" in cfg and "\nGROQ_API_KEY=" in cfg
    bat = (ROOT / "START_HERE.bat").read_bytes()
    assert b"\r\n" in bat and b"python auto_launch.py" in bat and b"pause" in bat
    src = (ROOT / "auto_launch.py").read_text(encoding="utf-8")
    for needle in ("pip", "pytest", "uvicorn", "streamlit", "webbrowser.open", "8000", "8501"):
        assert needle in src


def test_launcher_end_to_end_starts_both_services(tmp_path):
    """Launch API + dashboard for real on spare ports, check health, shut down cleanly."""
    import socket, subprocess, time, urllib.request
    def free():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
    a, u = free(), free()
    env = {**os.environ, "GEMINI_API_KEY": "", "GROQ_API_KEY": ""}
    p = subprocess.Popen([sys.executable, "auto_launch.py", "--no-install", "--no-tests", "--no-browser", "--api-port", str(a), "--ui-port", str(u)],
                         cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        ok = False
        for _ in range(120):
            time.sleep(1)
            try:
                h = urllib.request.urlopen(f"http://127.0.0.1:{u}/_stcore/health", timeout=2).read()
                j = urllib.request.urlopen(f"http://127.0.0.1:{a}/health", timeout=2).read()
                ok = b"ok" in h and b'"status"' in j
                if ok:
                    break
            except OSError:
                pass
            assert p.poll() is None, "launcher exited early"
        assert ok
    finally:
        p.terminate()
        try:
            p.wait(15)
        except subprocess.TimeoutExpired:
            p.kill()
