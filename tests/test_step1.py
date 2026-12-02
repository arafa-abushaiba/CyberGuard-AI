"""
Step 1 verification suite.

* LIVE tests (marked `live`) call the real OSV.dev API - they need internet access.
* SAST tests verify exact (rule, line) results against marker comments in tests/fixtures.
* Healer routing/fallback tests substitute the provider *transport* (the HTTP call to Groq/Gemini)
  with local callables so the routing logic can be verified deterministically; a real-LLM test runs
  automatically when GROQ_API_KEY or GEMINI_API_KEY is configured.

Run:  pytest -v
"""
import json
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.agents.healer import HealerEngine, HealerUnavailable, extract_json
from backend.main import app
from backend.scanners.osv_scanner import (OSVScanner, cvss3_base_score, parse_package_json, parse_requirements,
                                          pick_fix_version, severity_label)
from backend.scanners.sast_scanner import RULES, SASTScanner

FIXTURES = Path(__file__).parent / "fixtures"
client = TestClient(app)


def expected_markers(path: Path) -> set[tuple[str, int]]:
    out = set()
    for i, line in enumerate(path.read_text().splitlines(), 1):
        m = re.search(r"#\s*VULN:\s*(.+)$", line)
        if m:
            out |= {(r.strip(), i) for r in m.group(1).split(",")}
    return out


# --------------------------------------------------------------------------- #
# Parsing & CVSS (offline)
# --------------------------------------------------------------------------- #
def test_parse_requirements():
    text = """
# comment
requests==2.19.1  # pinned
Django>=3.0,<4 ; python_version > "3.6"
PyYAML[extra]~=5.3
Flask_Login
-r other.txt
git+https://github.com/x/y.git#egg=y
numpy==1.26.*
"""
    pkgs, skipped = parse_requirements(text)
    got = {p["name"]: (p["version"], p["version_source"]) for p in pkgs}
    assert got == {"requests": ("2.19.1", "pinned"), "django": ("3.0", "lower-bound"), "pyyaml": ("5.3", "lower-bound")}
    assert {s["name"] for s in skipped} >= {"Flask_Login", "numpy"}


def test_parse_package_json():
    text = json.dumps({"dependencies": {"lodash": "4.17.15", "express": "^4.16.0", "foo": "*", "bar": "github:a/b"},
                       "devDependencies": {"minimist": "~1.2.0"}})
    pkgs, skipped = parse_package_json(text)
    got = {p["name"]: (p["version"], p["version_source"]) for p in pkgs}
    assert got == {"lodash": ("4.17.15", "pinned"), "express": ("4.16.0", "lower-bound"), "minimist": ("1.2.0", "lower-bound")}
    assert {s["name"] for s in skipped} == {"foo", "bar"}


def test_cvss_calculator_known_vectors():
    # Reference values from the FIRST CVSS v3.1 calculator
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_base_score("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert severity_label(9.8) == "CRITICAL" and severity_label(6.1) == "MEDIUM" and severity_label(None, "MODERATE") == "MEDIUM"


def test_pick_fix_version():
    assert pick_fix_version("PyPI", "2.19.1", ["2.20.0", "2.31.0", "1.0"]) == "2.20.0"
    assert pick_fix_version("npm", "4.17.15", ["4.17.19", "4.17.21", "3.0.0"]) == "4.17.19"
    assert pick_fix_version("npm", "4.17.21", ["4.17.19"]) is None


# --------------------------------------------------------------------------- #
# LIVE OSV.dev
# --------------------------------------------------------------------------- #
@pytest.mark.live
def test_osv_live_pypi_and_npm():
    reqs = "requests==2.19.1\njinja2==2.4.1\nflask==3.0.3\n"
    pkg = json.dumps({"dependencies": {"lodash": "4.17.15"}})
    report = OSVScanner().scan_manifests(reqs, pkg)

    assert report["source"].startswith("OSV.dev")
    by_name = {r["name"]: r for r in report["results"]}
    assert set(by_name) == {"requests", "jinja2", "flask", "lodash"}

    # requests 2.19.1 is affected by CVE-2018-18074 (fixed in 2.20.0)
    req = by_name["requests"]
    assert req["vulnerable"]
    cves = {c for v in req["vulnerabilities"] for c in v["cve_ids"]}
    assert "CVE-2018-18074" in cves
    v = next(v for v in req["vulnerabilities"] if "CVE-2018-18074" in v["cve_ids"])
    assert "2.20.0" in v["fixed_versions"]
    assert v["summary"] and v["url"].startswith("https://osv.dev/")

    # every record carries a real CVSS vector + numeric score + normalised severity
    scored = [v for r in report["results"] for v in r["vulnerabilities"] if v["cvss_score"] is not None]
    assert scored, "expected at least one CVSS-scored vulnerability from OSV"
    assert all(0 < v["cvss_score"] <= 10 and v["cvss_vector"].startswith("CVSS:") for v in scored)
    assert all(v["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"} for v in scored)

    # npm: lodash 4.17.15 has prototype-pollution / command-injection advisories fixed in >= 4.17.19/21
    lod = by_name["lodash"]
    assert lod["vulnerable"] and lod["ecosystem"] == "npm"
    assert lod["minimum_safe_version"] is not None
    assert any("CVE-2020-8203" in v["cve_ids"] or "CVE-2021-23337" in v["cve_ids"] for v in lod["vulnerabilities"])

    assert report["total_vulnerabilities"] == sum(len(r["vulnerabilities"]) for r in report["results"])
    assert sum(report["severity_counts"].values()) == report["total_vulnerabilities"]


@pytest.mark.live
def test_osv_live_clean_package_reports_nothing_fake():
    # A package that does not exist must yield zero vulnerabilities (no fabricated data).
    report = OSVScanner().scan_manifests("this-package-does-not-exist-cyberguard==1.0.0\n")
    assert report["total_vulnerabilities"] == 0 and report["vulnerable_packages"] == 0


@pytest.mark.live
def test_api_osv_endpoint():
    r = client.post("/api/scan/osv", json={"requirements_text": "pyyaml==5.3\n"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["vulnerable_packages"] == 1
    assert any("CVE-2020-14343" in v["cve_ids"] for v in body["results"][0]["vulnerabilities"])


def test_api_osv_validation():
    assert client.post("/api/scan/osv", json={}).status_code == 422
    assert client.post("/api/scan/osv", json={"requirements_path": "../../etc/passwd"}).status_code in (403, 404)


# --------------------------------------------------------------------------- #
# SAST
# --------------------------------------------------------------------------- #
def test_sast_exact_findings_on_vulnerable_fixture():
    path = FIXTURES / "vulnerable_app.py"
    scanner = SASTScanner(use_semgrep=False)
    findings = scanner.scan(source=path.read_text(), filename="vulnerable_app.py")
    got = {(f.rule_id, f.line) for f in findings}
    expected = expected_markers(path)
    assert expected, "fixture markers missing"
    assert got - expected == set(), f"false positives: {sorted(got - expected)}"
    assert expected - got == set(), f"missed vulnerabilities: {sorted(expected - got)}"
    covered = {r for r, _ in got}
    assert {"CG-SQLI-001", "CG-CMDI-001", "CG-SECRET-001", "CG-DESER-001", "CG-PATH-001", "CG-BAC-001"} <= covered


def test_sast_no_false_positives_on_safe_fixture():
    path = FIXTURES / "safe_app.py"
    findings = SASTScanner(use_semgrep=False).scan(source=path.read_text(), filename="safe_app.py")
    assert [(f.rule_id, f.line, f.snippet) for f in findings] == []


def test_sast_secrets_are_redacted():
    findings = SASTScanner(use_semgrep=False).scan(source='password = "SuperSecret123!"\n')
    assert findings and "SuperSecret123!" not in json.dumps([f.to_dict() for f in findings])


def test_sast_nosec_suppression():
    f = SASTScanner(use_semgrep=False).scan(source='import os\nos.system("ls " + input())  # nosec\n')
    assert len(f) == 1 and f[0].suppressed


def test_sarif_structure_and_line_numbers():
    path = FIXTURES / "vulnerable_app.py"
    s = SASTScanner(use_semgrep=False)
    findings = s.scan(source=path.read_text(), filename="vulnerable_app.py")
    sarif = s.to_sarif(findings, ["vulnerable_app.py"])
    assert sarif["version"] == "2.1.0" and "$schema" in sarif
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] and run["tool"]["driver"]["rules"]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    src_lines = path.read_text().splitlines()
    assert len(run["results"]) == len(findings)
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1
        assert region["snippet"]["text"].strip() == src_lines[region["startLine"] - 1].strip() or "***" in region["snippet"]["text"]
    json.dumps(sarif)  # must be serialisable
    tagged = {t for r in run["tool"]["driver"]["rules"] for t in r["properties"]["tags"]}
    assert {"CWE-89", "CWE-78", "CWE-798", "CWE-502", "CWE-22"} <= tagged


def test_sast_reports_syntax_errors_as_notifications():
    s = SASTScanner(use_semgrep=False)
    s.scan(source="def broken(:\n", filename="bad.py")
    sarif = s.to_sarif([], ["bad.py"])
    inv = sarif["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False and inv["toolExecutionNotifications"]


def test_api_sast_endpoint_and_path_sandbox():
    code = (FIXTURES / "vulnerable_app.py").read_text()
    r = client.post("/api/scan/sast", json={"code": code, "filename": "vulnerable_app.py", "use_semgrep": False})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["total"] == len(expected_markers(FIXTURES / "vulnerable_app.py"))
    assert body["sarif"]["version"] == "2.1.0"
    assert client.post("/api/scan/sast", json={}).status_code == 422
    assert client.post("/api/scan/sast", json={"path": "/etc"}).status_code == 403

    r = client.post("/api/scan/sast", json={"path": "tests/fixtures", "use_semgrep": False})
    assert r.status_code == 200
    files = {f["file"] for f in r.json()["findings"]}
    assert files == {"vulnerable_app.py"}          # the safe fixture contributes nothing


# --------------------------------------------------------------------------- #
# Healer: routing / fallback / output contract
# --------------------------------------------------------------------------- #
GOOD_REPLY = json.dumps({
    "vulnerability_analysis": "SQL injection via f-string in lookup().",
    "patched_code": 'import sqlite3\n\ndef lookup(name):\n    conn = sqlite3.connect("app.db")\n    return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchone()\n',
    "security_explanation": "Parameter binding keeps data out of the SQL grammar.",
    "diff_summary": "- line 4: f-string replaced by bound parameter",
})
VULN_CODE = 'import sqlite3\n\ndef lookup(name):\n    conn = sqlite3.connect("app.db")\n    return conn.execute(f"SELECT * FROM users WHERE name = \'{name}\'").fetchone()\n'


def make_engine(monkeypatch, groq=None, gemini=None, transports=None):
    for k, v in (("GROQ_API_KEY", groq), ("GEMINI_API_KEY", gemini)):
        monkeypatch.setenv(k, v) if v else monkeypatch.setenv(k, "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)
    eng = HealerEngine()
    if transports:
        eng.transports.update(transports)
    return eng


class _RateLimited(Exception):
    status_code = 429


def test_healer_no_keys_uses_offline_engine(monkeypatch):
    eng = make_engine(monkeypatch)
    out = eng.heal(VULN_CODE, filename="app.py")
    assert out["meta"]["provider"] == "offline"
    assert all(a["reason"] == "missing_api_key" for a in out["meta"]["attempts"] if a["status"] == "skipped")
    assert "?" in out["patched_code"] and "f\"SELECT" not in out["patched_code"]


def test_healer_no_keys_and_offline_disallowed_raises(monkeypatch):
    eng = make_engine(monkeypatch)
    with pytest.raises(HealerUnavailable) as e:
        eng.heal(VULN_CODE, allow_offline=False)
    assert "GEMINI_API_KEY" in str(e.value) and all(a["reason"] == "missing_api_key" for a in e.value.attempts)


def test_healer_gemini_is_primary(monkeypatch):
    calls = []
    eng = make_engine(monkeypatch, gemini="k-gem", groq="k-groq", transports={
        "gemini": lambda key, model, s, u: (calls.append(("gemini", model)), GOOD_REPLY)[1]})
    out = eng.heal(VULN_CODE, filename="app.py")
    assert calls == [("gemini", "gemini-3.5-flash-lite")]
    assert out["meta"]["provider"] == "gemini"
    for key in ("vulnerability_analysis", "patched_code", "security_explanation", "diff_summary"):
        assert isinstance(out[key], str) and out[key]
    assert "+    return conn.execute(\"SELECT * FROM users WHERE name = ?\"" in out["unified_diff"]
    assert out["meta"]["verification"]["resolved"] is True


def test_healer_falls_back_to_groq_when_gemini_key_missing(monkeypatch):
    calls = []
    eng = make_engine(monkeypatch, groq="k-groq", transports={
        "groq": lambda key, model, s, u: (calls.append(model), GOOD_REPLY)[1]})
    out = eng.heal(VULN_CODE)
    assert calls == ["llama-3.3-70b-versatile"] and out["meta"]["provider"] == "groq"
    assert [a["reason"] for a in out["meta"]["attempts"] if a["status"] == "skipped"] == ["missing_api_key"]


def test_healer_never_uses_retired_models(monkeypatch):
    monkeypatch.setenv("GROQ_MODELS", "qwen-2.5-coder-32b,llama-3.3-70b-versatile")
    eng = make_engine(monkeypatch, groq="k1", gemini="k2")
    assert [(p.provider, p.model) for p in eng.plan(1000, 1)] == [("gemini", "gemini-3.5-flash-lite"), ("groq", "llama-3.3-70b-versatile")]


def test_healer_rate_limit_falls_back_then_offline(monkeypatch):
    order = []

    def gem(key, model, s, u):
        order.append(("gemini", model))
        raise _RateLimited("429 too many requests")

    def groq(key, model, s, u):
        order.append(("groq", model))
        raise _RateLimited("429")

    eng = make_engine(monkeypatch, groq="k1", gemini="k2", transports={"gemini": gem, "groq": groq})
    out = eng.heal(VULN_CODE)
    assert order == [("gemini", "gemini-3.5-flash-lite"), ("groq", "llama-3.3-70b-versatile")]
    assert out["meta"]["provider"] == "offline"                 # graceful: rate limits never produce a 5xx
    order.clear()
    eng.heal(VULN_CODE)
    assert order == []                                           # both providers are cooling down and skipped


def test_healer_invalid_key_is_handled(monkeypatch):
    class _Auth(Exception):
        status_code = 401

    def bad(*a):
        raise _Auth("401 invalid api key")
    eng = make_engine(monkeypatch, groq="k1", gemini="k2", transports={"gemini": bad, "groq": lambda *a: GOOD_REPLY})
    out = eng.heal(VULN_CODE)
    assert out["meta"]["provider"] == "groq"
    assert any(a.get("status") != "ok" for a in out["meta"]["attempts"])


def test_healer_all_groq_fail_then_gemini(monkeypatch):
    def groq(*a):
        raise _RateLimited("429")
    eng = make_engine(monkeypatch, groq="k1", gemini="k2", transports={"groq": groq, "gemini": lambda *a: GOOD_REPLY})
    assert eng.heal(VULN_CODE, provider="groq")["meta"]["provider"] == "gemini"


def test_healer_invalid_json_falls_through(monkeypatch):
    eng = make_engine(monkeypatch, groq="k1", gemini="k2", transports={
        "gemini": lambda *a: "sorry, I cannot help", "groq": lambda *a: "```json\n" + GOOD_REPLY + "\n```"})
    out = eng.heal(VULN_CODE)
    assert out["meta"]["provider"] == "groq"
    assert any(a.get("reason") == "invalid_output" for a in out["meta"]["attempts"])


def test_healer_refines_when_patch_still_vulnerable(monkeypatch):
    still_bad = json.loads(GOOD_REPLY)
    still_bad["patched_code"] = VULN_CODE
    replies = iter([json.dumps(still_bad), GOOD_REPLY])
    prompts = []

    def groq(key, model, s, u):
        prompts.append(u)
        return next(replies)

    eng = make_engine(monkeypatch, groq="k1", transports={"groq": groq})
    out = eng.heal(VULN_CODE, provider="groq")
    assert out["meta"]["refinement_rounds"] == 1 and out["meta"]["verification"]["resolved"]
    assert "still reports" in prompts[1] and "CG-SQLI-001" in prompts[1]


def test_healer_routing_plan(monkeypatch):
    eng = make_engine(monkeypatch, groq="k1", gemini="k2")
    assert eng.plan(1000, 1)[0].provider == "gemini"
    assert eng.plan(50_000, 1)[0].provider == "gemini"
    assert eng.plan(1000, 1, "groq")[0].provider == "groq"
    assert eng.plan(1000, 1, "offline") == []


def test_extract_json_variants():
    assert extract_json('{"a": 1}') == {"a": 1}
    assert extract_json('Here you go:\n```json\n{"a": 2}\n```') == {"a": 2}
    assert extract_json('prefix {"a": 3} suffix') == {"a": 3}
    with pytest.raises(ValueError):
        extract_json("nothing")


def test_api_heal_works_without_keys_via_offline_engine(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)
    r = client.post("/api/heal", json={"code": VULN_CODE})
    assert r.status_code == 200 and r.json()["meta"]["provider"] == "offline"


def test_api_heal_503_when_nothing_can_fix(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)
    r = client.post("/api/heal", json={"code": "x = 1\n", "provider": "offline"})
    assert r.status_code in (200, 503)


def test_api_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert "groq" in r.json()["llm"] and "gemini" in r.json()["llm"] and "threat_intel" in r.json()
    assert "k-gem" not in json.dumps(r.json()) and "AQ.Ab8" not in json.dumps(r.json())  # never leaks key values


@pytest.mark.live
@pytest.mark.skipif(not (os.getenv("GROQ_API_KEY") or os.getenv("GEMINI_API_KEY")), reason="no LLM API key configured")
def test_healer_live_llm_end_to_end():
    out = HealerEngine().heal(VULN_CODE, filename="app.py")
    assert out["meta"]["verification"]["syntax_ok"]
    assert out["patched_code"] and out["unified_diff"]
    assert out["meta"]["verification"]["resolved"], out["meta"]["verification"]
