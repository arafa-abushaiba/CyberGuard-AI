"""
Tests for Tab 8 - the Live Sentinel & Continuous Monitor backend/API/UI (``backend/sentinel_monitor.py``,
the ``/api/sentinel/*`` endpoints in ``backend/main.py``, and the "\U0001F6E1️ Live Sentinel" Streamlit tab).

Covers: watchlist persistence, File Integrity Monitoring (FIM) tamper detection, CISA KEV auto-matching
(both the exact folder/OSV path and the fuzzy website path), log/attack-burst anomaly detection,
deterministic-scoring reproducibility, bilingual/PDF incident-report output, the FastAPI endpoints, and
the Streamlit UI tab itself.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.sentinel_monitor as sm

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    # Force the offline/template path everywhere, exactly like the rest of the suite, so scoring and
    # report shape are deterministic and no real LLM call is ever made from a test.
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)
    # Never let a test accidentally dispatch a real webhook/Telegram/SMTP alert.
    for var in ("SENTINEL_WEBHOOK_URL", "SENTINEL_TELEGRAM_BOT_TOKEN", "SENTINEL_TELEGRAM_CHAT_ID",
               "SENTINEL_SMTP_HOST", "SENTINEL_BACKGROUND_LOOP"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture()
def isolated_store(tmp_path, monkeypatch):
    """Give every test its own watchlist/alerts JSON files so tests never see each other's state."""
    monkeypatch.setattr(sm, "WATCHLIST_FILE", tmp_path / "watchlist.json")
    monkeypatch.setattr(sm, "ALERTS_FILE", tmp_path / "alerts.json")
    return tmp_path


@pytest.fixture()
def project_dir(tmp_path):
    proj = tmp_path / "hosted_app"
    proj.mkdir()
    (proj / "app.py").write_text("print('hello world')\n", encoding="utf-8")
    (proj / "requirements.txt").write_text("flask==1.0\n", encoding="utf-8")
    return proj


# --------------------------------------------------------------------------- local HTTP server (no live network)
class _Handler(BaseHTTPRequestHandler):
    body = b"<html><head><title>Demo Site</title></head><body>Hello</body></html>"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "nginx/1.18.0")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def local_site():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture()
def allow_private_site_check(monkeypatch):
    """sentinel_monitor.check_site() deliberately hard-codes allow_private=False (SSRF protection) -
    exactly like the live Website Auditor it reuses `_wa_get`/`_wa_validate` from. To exercise the real
    heartbeat logic against a local test server (127.0.0.1), allow private/loopback hosts for this test
    only, the same way tests/test_upgrade.py's `local_site` fixture does for the URL auditor itself."""
    import backend.scanners.web_auditor as wa
    monkeypatch.setattr(sm, "_wa_get", lambda url: wa._get(url, allow_private=True))
    monkeypatch.setattr(sm, "_wa_validate", lambda url: wa._validate(url, allow_private=True))


# =================================================================================================
# Watchlist persistence
# =================================================================================================
def test_add_list_remove_folder_target(isolated_store, project_dir):
    assert sm.list_targets() == []
    t = sm.add_target("folder", str(project_dir), label="My Hosted App")
    assert t["label"] == "My Hosted App" and t["kind"] == "folder" and t["enabled"] is True
    assert sm.list_targets() == [t]
    assert sm.get_target(t["id"])["id"] == t["id"]
    assert sm.remove_target(t["id"]) is True
    assert sm.list_targets() == []
    assert sm.remove_target(t["id"]) is False  # already gone


def test_add_website_target_normalizes_and_validates(isolated_store):
    t = sm.add_target("website", "https://example.com/", label="Demo")
    assert t["value"] == "https://example.com/"
    with pytest.raises(sm.SentinelError):
        sm.add_target("website", "ftp://example.com")  # same SSRF/scheme guard as the URL auditor
    with pytest.raises(sm.SentinelError):
        sm.add_target("website", "http://127.0.0.1/")  # SSRF protection blocks private/loopback hosts


def test_add_target_rejects_bad_kind_and_empty_value(isolated_store):
    with pytest.raises(sm.SentinelError):
        sm.add_target("not-a-kind", "https://example.com")
    with pytest.raises(sm.SentinelError):
        sm.add_target("website", "   ")


def test_duplicate_target_rejected(isolated_store, project_dir):
    sm.add_target("folder", str(project_dir))
    with pytest.raises(sm.SentinelError):
        sm.add_target("folder", str(project_dir))


def test_folder_target_blocks_dangerous_paths(isolated_store, tmp_path):
    with pytest.raises(sm.SentinelError):
        sm.add_target("folder", str(Path.home()))


def test_interval_seconds_floor_enforced(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir), interval_seconds=1)
    assert t["interval_seconds"] == 30  # floor


def test_watchlist_persists_across_module_reload_of_same_file(isolated_store, project_dir):
    sm.add_target("folder", str(project_dir), label="Persisted")
    reloaded = json.loads(sm.WATCHLIST_FILE.read_text(encoding="utf-8"))
    assert len(reloaded) == 1 and reloaded[0]["label"] == "Persisted"


# =================================================================================================
# File Integrity Monitoring (FIM)
# =================================================================================================
def test_fim_first_sweep_establishes_baseline_with_no_anomalies(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir))
    result = sm.check_folder(t)
    assert result["anomalies"] == []
    assert result["observed"]["file_count"] == 2  # app.py + requirements.txt


def test_fim_detects_created_modified_and_deleted_files(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir))
    baseline = sm.check_folder(t)["observed"]
    sm._update_target(t["id"], baseline={"files": baseline["files"]})
    t = sm.get_target(t["id"])

    (project_dir / "app.py").write_text("print('modified')\n", encoding="utf-8")
    (project_dir / "new_module.py").write_text("x = 1\n", encoding="utf-8")
    (project_dir / "requirements.txt").unlink()

    result = sm.check_folder(t)
    types = {a["type"] for a in result["anomalies"]}
    assert "FIM_FILE_MODIFIED" in types
    assert "FIM_FILE_CREATED" in types
    assert "FIM_FILE_DELETED" in types


def test_fim_flags_dependency_manifest_drift_as_high_severity(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir))
    baseline = sm.check_folder(t)["observed"]
    sm._update_target(t["id"], baseline={"files": baseline["files"]})
    t = sm.get_target(t["id"])

    (project_dir / "requirements.txt").write_text("flask==1.0\nrequests==2.0\n", encoding="utf-8")
    result = sm.check_folder(t)
    dep = next(a for a in result["anomalies"] if a["type"] == "FIM_DEPENDENCY_DRIFT")
    assert dep["severity"] == "HIGH"


def test_fim_detects_webshell_by_extension_and_content_signature(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir))
    baseline = sm.check_folder(t)["observed"]
    sm._update_target(t["id"], baseline={"files": baseline["files"]})
    t = sm.get_target(t["id"])

    (project_dir / "shell.php").write_text("<?php eval($_POST['cmd']); ?>", encoding="utf-8")
    result = sm.check_folder(t)
    created = [a for a in result["anomalies"] if a["type"] == "FIM_FILE_CREATED"]
    assert len(created) == 1
    assert created[0]["severity"] == "CRITICAL"
    assert "web-shell" in created[0]["detail"] or "backdoor" in created[0]["detail"]


def test_fim_missing_folder_raises_high_severity_anomaly(isolated_store, project_dir):
    t = sm.add_target("folder", str(project_dir))
    import shutil
    shutil.rmtree(project_dir)
    result = sm.check_folder(t)
    assert result["anomalies"][0]["type"] == "FOLDER_MISSING"
    assert result["anomalies"][0]["severity"] == "HIGH"


# =================================================================================================
# Website heartbeat
# =================================================================================================
def test_site_first_sweep_establishes_baseline(isolated_store, local_site, allow_private_site_check):
    t = sm.add_target("website", local_site)
    result = sm.check_site(t)
    assert result["anomalies"] == []
    assert result["observed"]["reachable"] is True
    assert result["observed"]["status"] == 200


def test_site_detects_header_drift_and_content_change(isolated_store, local_site, allow_private_site_check, monkeypatch):
    t = sm.add_target("website", local_site)
    baseline = sm.check_site(t)["observed"]
    sm._update_target(t["id"], baseline=baseline)
    t = sm.get_target(t["id"])

    monkeypatch.setattr(sm, "analyze_headers", lambda headers, https, extra: [])
    monkeypatch.setattr(sm, "header_score", lambda items: (0, "F"))
    _Handler.body = b"<html><head><title>Defaced!</title></head><body>owned</body></html>"
    try:
        result = sm.check_site(t)
    finally:
        _Handler.body = b"<html><head><title>Demo Site</title></head><body>Hello</body></html>"
    types = {a["type"] for a in result["anomalies"]}
    assert "HEADER_DRIFT" in types
    assert "CONTENT_CHANGED" in types


def test_site_unreachable_raises_anomaly(isolated_store):
    t = {"kind": "website", "value": "http://127.0.0.1:1/", "baseline": {}}
    result = sm.check_site(t)
    assert result["observed"]["reachable"] is False
    assert result["anomalies"][0]["type"] == "SITE_UNREACHABLE"


# =================================================================================================
# CISA KEV auto-matching
# =================================================================================================
def test_folder_target_exact_kev_match_via_osv(isolated_store, project_dir, monkeypatch):
    """Folder targets resolve EXACT CVE ids via OSV + ThreatIntel.radar - never a bare-name fuzzy
    search - so a generically-named package ('flask') only matches when a real CVE id ties it to the
    live KEV catalog."""
    from backend.rag.threat_intel import ThreatIntel
    ti = ThreatIntel(project_dir.parent / "chroma", project_dir.parent / "cache.json",
                     project_dir.parent / "meta.json", url="http://127.0.0.1:1/unreachable", timeout=1)
    ti.ensure_ready()  # live fetch fails fast -> falls back to the bundled KEV snapshot
    monkeypatch.setattr(sm, "get_threat_intel", lambda: ti)

    canned_osv = {"results": [{"name": "log4j", "version": "2.14", "ecosystem": "Maven", "vulnerabilities": [
        {"id": "GHSA-x", "cve_ids": ["CVE-2021-44228"], "recommended_fix": "2.17.1", "cvss_score": 10.0}]}]}
    monkeypatch.setattr("backend.scanners.osv_scanner.OSVScanner.scan_manifests",
                       lambda self, req=None, pkg=None: canned_osv)

    t = sm.add_target("folder", str(project_dir))
    matches = sm.kev_matches_for_target(t, {"observed": {}})
    assert matches and matches[0]["cve_id"] == "CVE-2021-44228"


def test_folder_target_no_exact_cve_means_no_false_positive(isolated_store, project_dir, monkeypatch):
    """Regression test for the original bug: fuzzy-matching bare package names (e.g. 'flask') against
    the KEV catalog produced spurious matches. The folder path must only ever surface a real CVE id."""
    monkeypatch.setattr("backend.scanners.osv_scanner.OSVScanner.scan_manifests",
                       lambda self, req=None, pkg=None: {"results": []})
    t = sm.add_target("folder", str(project_dir))
    matches = sm.kev_matches_for_target(t, {"observed": {}})
    assert matches == []


def test_website_target_uses_fuzzy_tech_name_matching(isolated_store, local_site, allow_private_site_check, monkeypatch):
    calls = {}

    def fake_kev_matches_for(terms, limit=8):
        calls["terms"] = terms
        return [{"cve_id": "CVE-0000-0000", "product": "nginx", "name": "fake", "known_ransomware_use": "Unknown"}]

    monkeypatch.setattr(sm, "kev_matches_for", fake_kev_matches_for)
    t = sm.add_target("website", local_site)
    observed = sm.check_site(t)
    matches = sm.kev_matches_for_target(t, observed)
    assert matches and matches[0]["cve_id"] == "CVE-0000-0000"
    assert "terms" in calls  # fuzzy path was actually used for a website target


def test_sweep_target_raises_new_cisa_kev_exposure_alert_once(isolated_store, project_dir, monkeypatch):
    monkeypatch.setattr(sm, "kev_matches_for_target",
                       lambda target, result: [{"cve_id": "CVE-2099-9999", "product": "demo", "name": "Demo Vuln",
                                                "known_ransomware_use": "Known"}])
    t = sm.add_target("folder", str(project_dir))
    alerts = sm.sweep_target(t)
    assert any(a["trigger_type"] == "NEW_CISA_KEV_EXPOSURE" for a in alerts)
    # a second sweep with the SAME cve must not re-raise (only *new* matches trigger an alert)
    t2 = sm.get_target(t["id"])
    alerts2 = sm.sweep_target(t2)
    assert not any(a["trigger_type"] == "NEW_CISA_KEV_EXPOSURE" for a in alerts2)


# =================================================================================================
# Log / attack-burst anomaly detection
# =================================================================================================
def test_generate_demo_attack_log_trips_all_five_anomaly_types():
    result = sm.analyze_log_text(sm.generate_demo_attack_log())
    types = {a["type"] for a in result["anomalies"]}
    assert types == {"BRUTE_FORCE_LOGIN", "PATH_TRAVERSAL_PROBE", "SQLI_PAYLOAD", "XSS_PAYLOAD", "IP_REQUEST_SPIKE"}


def test_brute_force_count_is_not_inflated_by_path_traversal_regex():
    result = sm.analyze_log_text(sm.generate_demo_attack_log())
    brute = next(a for a in result["anomalies"] if a["type"] == "BRUTE_FORCE_LOGIN")
    traversal = next(a for a in result["anomalies"] if a["type"] == "PATH_TRAVERSAL_PROBE")
    assert "12" in brute["detail"]
    assert "3" in traversal["detail"]


def test_clean_log_produces_no_anomalies():
    ips = [f"198.51.100.{n}" for n in range(1, 6)]
    clean = "\n".join(f'{ips[i % 5]} - - [02/Dec/2026:10:00:{i:02d} +0000] "GET / HTTP/1.1" 200 "-" "Mozilla/5.0"' for i in range(25))
    result = sm.analyze_log_text(clean)
    assert result["anomalies"] == []


def test_sqli_and_xss_detected_in_a_single_custom_line():
    log = ('203.0.113.5 - - [-] "GET /items?id=1 UNION SELECT username,password FROM users-- HTTP/1.1" 200\n'
          '203.0.113.5 - - [-] "GET /c?x=<script>alert(1)</script> HTTP/1.1" 200')
    result = sm.analyze_log_text(log)
    types = {a["type"] for a in result["anomalies"]}
    assert {"SQLI_PAYLOAD", "XSS_PAYLOAD"} <= types


# =================================================================================================
# Deterministic scoring
# =================================================================================================
def test_offline_report_risk_score_is_reproducible(isolated_store):
    anomalies = [{"type": "FIM_FILE_CREATED", "severity": "CRITICAL", "detail": "new file created: shell.php (content matches a known web-shell/backdoor pattern)"}]
    r1 = sm.build_incident_report("FIM_TAMPER", {"label": "t", "kind": "folder", "value": "x"}, anomalies, [])
    r2 = sm.build_incident_report("FIM_TAMPER", {"label": "t", "kind": "folder", "value": "x"}, anomalies, [])
    assert r1["dashboard"]["risk_score"] == r2["dashboard"]["risk_score"]
    assert 0 <= r1["dashboard"]["risk_score"] <= 100


def test_critical_web_shell_scores_higher_than_a_lone_low_severity_anomaly(isolated_store):
    critical = [{"type": "FIM_FILE_CREATED", "severity": "CRITICAL", "detail": "new file created: shell.php (content matches a known web-shell/backdoor pattern)"}]
    low = [{"type": "CONTENT_CHANGED", "severity": "LOW", "detail": "page content hash changed"}]
    r_crit = sm.build_incident_report("FIM_TAMPER", None, critical, [])
    r_low = sm.build_incident_report("SITE_ANOMALY", None, low, [])
    assert r_crit["dashboard"]["risk_score"] > r_low["dashboard"]["risk_score"]


def test_worst_anomaly_severity_independent_of_risk_score(isolated_store):
    anomalies = [{"type": "FIM_FILE_CREATED", "severity": "CRITICAL", "detail": "webshell dropped"},
                {"type": "CONTENT_CHANGED", "severity": "LOW", "detail": "minor drift"}]
    assert sm.worst_anomaly_severity(anomalies) == "CRITICAL"
    report = sm.build_incident_report("FIM_TAMPER", None, anomalies, [])
    # risk_score is a holistic aggregate - it need not itself be >=80 for the alert badge to read CRITICAL
    assert isinstance(report["dashboard"]["risk_score"], (int, float))


def test_worst_anomaly_severity_empty_list_is_none():
    assert sm.worst_anomaly_severity([]) is None


# =================================================================================================
# Bilingual / PDF output shape
# =================================================================================================
def test_offline_incident_report_has_full_bilingual_dashboard_shape(isolated_store):
    anomalies = [{"type": "FIM_FILE_MODIFIED", "severity": "MEDIUM", "detail": "file modified: app.py"}]
    report = sm.build_incident_report("FIM_TAMPER", {"label": "Demo"}, anomalies, [])
    assert report["ai_used"] is False
    for key in ("summary", "business_logic_risks", "priority_fixes", "confidence", "meta", "kev_matches", "dashboard"):
        assert key in report
    dash = report["dashboard"]
    for key in ("risk_score", "posture_scores", "attack_chain_nodes", "attack_chain_edges",
               "attacker_persona_simulation", "novel_findings"):
        assert key in dash


def test_incident_report_pdf_renders_english_and_arabic(isolated_store):
    from backend.pdf_report import build_report_pdf
    anomalies = [{"type": "FIM_FILE_CREATED", "severity": "CRITICAL", "detail": "new file created: shell.php (content matches a known web-shell/backdoor pattern)"}]
    report = sm.build_incident_report("FIM_TAMPER", {"label": "Demo Project"}, anomalies, [])
    pdf_en = build_report_pdf(report, "en", scanner_name="Live Sentinel Incident", target="Demo Project")
    pdf_ar = build_report_pdf(report, "ar", scanner_name="Live Sentinel Incident", target="Demo Project")
    assert pdf_en[:4] == b"%PDF" and len(pdf_en) > 500
    assert pdf_ar[:4] == b"%PDF" and len(pdf_ar) > 500


# =================================================================================================
# FastAPI endpoints
# =================================================================================================
@pytest.fixture()
def client(isolated_store):
    from backend.main import app
    with TestClient(app) as c:
        yield c


def test_api_sentinel_target_crud_and_sweep(client, project_dir):
    r = client.get("/api/sentinel/targets")
    assert r.status_code == 200 and r.json()["targets"] == []

    r = client.post("/api/sentinel/targets", json={"kind": "folder", "value": str(project_dir), "label": "API Test"})
    assert r.status_code == 200
    target_id = r.json()["id"]

    r = client.get("/api/sentinel/targets")
    assert len(r.json()["targets"]) == 1

    r = client.post("/api/sentinel/check-now", json={"target_id": target_id})
    assert r.status_code == 200 and r.json()["targets_checked"] == 1

    r = client.delete(f"/api/sentinel/targets/{target_id}")
    assert r.status_code == 200 and r.json()["removed"] is True

    r = client.delete(f"/api/sentinel/targets/{target_id}")
    assert r.status_code == 404


def test_api_sentinel_add_target_validation_error(client):
    r = client.post("/api/sentinel/targets", json={"kind": "website", "value": "ftp://bad-scheme.example"})
    assert r.status_code == 422


def test_api_sentinel_analyze_logs_creates_alert_and_lists_it(client):
    r = client.post("/api/sentinel/analyze-logs", json={"log_text": sm.generate_demo_attack_log(), "target_label": "Pasted log"})
    assert r.status_code == 200
    body = r.json()
    assert len(body["anomalies"]) == 5
    assert body["alert"] is not None
    assert body["alert"]["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW")

    r = client.get("/api/sentinel/alerts")
    assert r.status_code == 200
    alerts = r.json()["alerts"]
    assert len(alerts) == 1 and alerts[0]["acknowledged"] is False

    alert_id = alerts[0]["id"]
    r = client.post(f"/api/sentinel/alerts/{alert_id}/ack")
    assert r.status_code == 200 and r.json()["acknowledged"] is True

    r = client.get("/api/sentinel/alerts?unacknowledged_only=true")
    assert r.json()["alerts"] == []

    r = client.post(f"/api/sentinel/alerts/does-not-exist/ack")
    assert r.status_code == 404


def test_api_sentinel_analyze_logs_clean_log_creates_no_alert(client):
    clean = "198.51.100.5 - - [-] \"GET / HTTP/1.1\" 200"
    r = client.post("/api/sentinel/analyze-logs", json={"log_text": clean})
    assert r.status_code == 200 and r.json()["alert"] is None


def test_api_sentinel_check_now_without_target_id_sweeps_all(client, project_dir):
    client.post("/api/sentinel/targets", json={"kind": "folder", "value": str(project_dir)})
    r = client.post("/api/sentinel/check-now", json={})
    assert r.status_code == 200 and r.json()["targets_checked"] == 1


# =================================================================================================
# Streamlit UI tab ("\U0001F6E1️ Live Sentinel")
# =================================================================================================
def test_sentinel_tab_renders_without_exception(isolated_store):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=120).run()
    assert not at.exception
    labels = [getattr(tb, "label", None) for tb in at.tabs]
    assert "\U0001F6E1️ Live Sentinel" in labels


def test_sentinel_tab_demo_burst_and_log_analysis_flow(isolated_store):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=120).run()
    assert not at.exception

    burst_btn = next(b for b in at.button if "Simulate Suspicious Attack Burst" in b.label)
    burst_btn.click().run()
    assert not at.exception

    text_area = next(t for t in at.text_area if t.key == "sentinel_log_text")
    assert len(text_area.value) > 100

    analyze_btn = next(b for b in at.button if "Analyze Log Feed" in b.label)
    analyze_btn.click().run()
    assert not at.exception

    result = at.session_state["sentinel_log_result"]
    assert len(result["anomalies"]) == 5
    assert result["alert"] is not None

    # the Alert Center must now expose an inspector for the freshly-created incident, with its
    # bilingual language toggle rendered via the shared render_ai_dashboard component
    inspector = next((s for s in at.selectbox if s.label == "\U0001F50D Inspect incident"), None)
    assert inspector is not None and len(inspector.options) == 1


def test_sentinel_tab_add_folder_target_and_sweep(isolated_store, project_dir):
    from streamlit.testing.v1 import AppTest
    at = AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=120).run()
    assert not at.exception

    kind_box = next(s for s in at.selectbox if s.label == "Target type")
    kind_box.set_value("folder")
    value_input = next(t for t in at.text_input if "URL or absolute folder path" in t.label)
    value_input.set_value(str(project_dir))
    submit = next(b for b in at.button if "Add to Watchlist" in b.label)
    submit.click().run()
    assert not at.exception
    assert len(sm.list_targets()) == 1

    sweep_btn = next(b for b in at.button if "Run Sentinel Sweep Now" in b.label)
    assert sweep_btn.disabled is False
    sweep_btn.click().run()
    assert not at.exception
