"""Disk-streamed uploads (1 GB), local-folder audit, and the 1-click demo samples for every new feature."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
import sys
import tracemalloc
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo_samples"
CODE = (DEMO / "vulnerable_app.py").read_text(encoding="utf-8")
posix_only = pytest.mark.skipif(os.name == "nt", reason="symlink / permission semantics are POSIX-specific")


@pytest.fixture(scope="module")
def client():
    from backend.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _no_keys(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setattr("backend.agents.healer.load_dotenv", lambda *a, **k: None)


@pytest.fixture(scope="module", autouse=True)
def _demo_assets():
    from backend.demo_assets import ensure_demo_assets
    ensure_demo_assets()


# =========================================================================== config / limits
def test_upload_limit_is_1gb_everywhere():
    cfg = (ROOT / ".streamlit/config.toml").read_text()
    assert "maxUploadSize = 1024" in cfg
    from backend.scanners.stream_audit import MAX_UPLOAD_BYTES
    assert MAX_UPLOAD_BYTES == 1024 * 1024 * 1024
    assert "1GB per file" in (ROOT / "frontend/app.py").read_text(encoding="utf-8")


# =========================================================================== streaming primitives
def test_stream_to_tempfile_enforces_limit_and_cleans_up():
    from backend.scanners.stream_audit import UploadTooLarge, stream_to_tempfile
    d, p, n = stream_to_tempfile(iter([b"a" * 1000, b"b" * 500]), 4096, ".zip")
    assert n == 1500 and p.read_bytes()[:1] == b"a" and p.name == "payload.zip"
    if os.name != "nt":
        assert (p.stat().st_mode & 0o077) == 0 and (d.stat().st_mode & 0o077) == 0       # private to the current user
    from backend.scanners.stream_audit import cleanup_dir
    cleanup_dir(d); assert not d.exists()
    created = []
    import tempfile
    before = set(Path(tempfile.gettempdir()).glob("cg_up_*"))
    with pytest.raises(UploadTooLarge):
        stream_to_tempfile(iter([b"x" * 3000, b"y" * 3000]), 4096)
    with pytest.raises(ValueError):
        stream_to_tempfile(iter([]), 4096)
    assert set(Path(tempfile.gettempdir()).glob("cg_up_*")) == before                      # nothing leaked on failure


def test_filters_skip_heavy_dirs_and_media():
    from backend.scanners.stream_audit import SKIP_DIRS, is_media, is_relevant
    assert {"node_modules", ".git", "venv", "__pycache__"} <= SKIP_DIRS
    for name in ("clip.mp4", "movie.MKV", "song.mp3", "photo.jpg", "bundle.min.js", "x.map", "font.woff2"):
        assert is_media(name) and not is_relevant(name), name
    for name in ("app.py", "a/b/C.tsx", "package.json", "requirements-dev.txt", "spec.yaml", "stub.pyc", "x.dll"):
        assert is_relevant(name), name
    assert not is_relevant("notes.txt") and not is_relevant("README.md")


# =========================================================================== disk-streamed ZIP
def _zip(path: Path, members: dict, stored_big: int = 0):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in members.items():
            z.writestr(k, v)
        if stored_big:
            zi = zipfile.ZipInfo("proj/assets/big.dat"); zi.compress_type = zipfile.ZIP_STORED
            with z.open(zi, "w", force_zip64=True) as f:
                for _ in range(stored_big // (1 << 20)):
                    f.write(os.urandom(1 << 20))
    return path


def test_zip_on_disk_does_not_load_archive_or_media_into_memory(tmp_path):
    from backend.project_audit import audit_zip_path
    zp = _zip(tmp_path / "big.zip", {"proj/app.py": CODE, "proj/node_modules/x.js": "eval(1)", "proj/.git/config": "[core]", "proj/intro.mp4": b"\0" * 10000},
              stored_big=80 * 1024 * 1024)
    assert zp.stat().st_size > 80 * 1024 * 1024
    tracemalloc.start()
    rep = audit_zip_path(zp, "big.zip")
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 45 * 1024 * 1024, f"peak {peak / 1e6:.0f} MB - archive must not be loaded into RAM"
    assert rep["source"] == "zip-on-disk" and rep["totals"]["python_files"] == 1 and rep["patched_count"] == 1
    sc = rep["skip_counts"]
    assert sc["skipped_dirs"] == 2 and sc["skipped_media"] == 1 and sc["skipped_other"] >= 1       # big.dat is neither code nor media -> never read
    assert rep["bytes_scanned"] < 100_000
    assert "patched_zip_b64" not in rep and Path(rep["patched_zip_path"]).is_file()


def test_zip_on_disk_guards_and_higher_entry_limit(tmp_path):
    from backend.project_audit import audit_zip_path
    many = _zip(tmp_path / "many.zip", {f"f{i}.txt": "x" for i in range(1600)} | {"ok.py": "x = 1\n"})
    assert audit_zip_path(many, "many.zip")["totals"]["python_files"] == 1            # in-memory mode would refuse 1600 entries; disk mode accepts
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("../escape.py", "x=1")
        f.writestr("/abs.py", "x=1")
        zi = zipfile.ZipInfo("lnk.py"); zi.create_system = 3; zi.external_attr = 0o120777 << 16
        f.writestr(zi, "/etc/passwd")
        f.writestr("fine.py", "y = 2\n")
    rep = audit_zip_path(z, "evil.zip")
    reasons = " ".join(s["reason"] for s in rep["skipped"])
    assert "zip-slip" in reasons and "symlink" in reasons and [f["file"] for f in rep["files"]] == ["fine.py"]
    with pytest.raises(ValueError):
        audit_zip_path(_bad(tmp_path), "bad.zip")


def _bad(tmp_path):
    p = tmp_path / "bad.zip"; p.write_bytes(b"this is not a zip"); return p


def test_patched_only_archive_for_large_projects(tmp_path, monkeypatch):
    import backend.project_audit as PA
    monkeypatch.setattr(PA, "PATCHED_ONLY_ABOVE", 1000)
    zp = _zip(tmp_path / "p.zip", {"proj/app.py": CODE, "proj/readme.json": "{}", "proj/lib/other.py": "x = 1\n" * 300})
    rep = PA.audit_zip_path(zp, "p.zip")
    assert rep["patched_only"] is True
    names = zipfile.ZipFile(rep["patched_zip_path"]).namelist()
    assert "proj/app.py" in names and "CYBERGUARD_REPORT.json" in names and not any("other.py" in n for n in names)


# =========================================================================== streaming endpoint + download
def test_upload_stream_endpoint_zip_roundtrip(client, tmp_path):
    zp = _zip(tmp_path / "s.zip", {"proj/app.py": CODE, "proj/node_modules/x.js": "eval(1)"})
    body = zp.read_bytes()
    r = client.post("/api/analyze/upload-stream", params={"filename": "s.zip"}, content=iter([body[i:i + 4096] for i in range(0, len(body), 4096)]),
                    headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 200, r.text
    rep = r.json()["report"]
    assert rep["patched_count"] == 1 and rep["skip_counts"]["skipped_dirs"] == 1
    d = client.get("/api/download/" + rep["patched_zip_id"])
    assert d.status_code == 200
    z = zipfile.ZipFile(io.BytesIO(d.content))
    assert "proj/app.py" in z.namelist() and "eval(" not in z.read("proj/app.py").decode().replace("literal_eval", "")
    assert client.get("/api/download/" + "0" * 32).status_code == 404 and client.get("/api/download/../../etc/passwd").status_code in (404, 422)
    assert client.get("/api/download/not-a-valid-id").status_code == 404


def test_upload_stream_endpoint_limits_and_errors(client, monkeypatch):
    import backend.scanners.stream_audit as SA
    monkeypatch.setattr(SA, "MAX_UPLOAD_BYTES", 2048)
    r = client.post("/api/analyze/upload-stream", params={"filename": "big.zip"}, content=b"PK\x03\x04" + b"0" * 5000, headers={"Content-Type": "application/octet-stream"})
    assert r.status_code == 413
    monkeypatch.undo()
    assert client.post("/api/analyze/upload-stream", params={"filename": "x.py"}, content=b"", headers={"Content-Type": "application/octet-stream"}).status_code == 422
    assert client.post("/api/analyze/upload-stream", params={"filename": "notes.docx"}, content=b"hello").status_code == 422
    r = client.post("/api/analyze/upload-stream", params={"filename": "../../evil.py"}, content=CODE.encode())
    assert r.status_code == 200 and r.json()["filename"] == "evil.py"                       # path components stripped
    assert client.post("/api/analyze/upload-stream", params={"filename": "libvuln.exe"}, content=b"MZ" + b"\0" * 50).status_code == 422


def test_single_file_size_cap_message(tmp_path):
    from backend.project_audit import analyze_path
    p = tmp_path / "huge.js"; p.write_bytes(b"a" * (5 * 1024 * 1024))
    with pytest.raises(ValueError, match="zip"):
        analyze_path(p, "huge.js")


# =========================================================================== local folder audit
@pytest.fixture()
def site(tmp_path):
    root = tmp_path / "MyWebsite"
    (root / "src").mkdir(parents=True); (root / "node_modules/lib").mkdir(parents=True); (root / ".git").mkdir(); (root / "media").mkdir(); (root / "venv/lib").mkdir(parents=True)
    (root / "app.py").write_text(CODE)
    (root / "src/App.jsx").write_text((DEMO / "vulnerable_react.jsx").read_text())
    (root / "requirements.txt").write_text((DEMO / "vulnerable_requirements.txt").read_text())
    (root / "node_modules/lib/index.js").write_text("eval(x)")
    (root / "venv/lib/x.py").write_text(CODE)
    (root / ".git/config").write_text("[core]")
    (root / "media/promo.mp4").write_bytes(os.urandom(300_000))
    (root / "notes.md").write_text("# hi")
    return root


def test_local_folder_audit_is_zero_copy_and_non_destructive(site):
    from backend.project_audit import audit_folder
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in site.rglob("*") if p.is_file()}
    rep = audit_folder(str(site))
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in site.rglob("*") if p.is_file()}
    assert before == after                                                                   # originals untouched
    assert rep["source"] == "local-folder" and rep["totals"]["python_files"] == 1 and rep["totals"]["frontend_files"] == 1
    assert not any("node_modules" in f["file"] or "venv" in f["file"] for f in rep["files"])
    sc = rep["skip_counts"]
    assert sc["skipped_dirs"] >= 3 and sc["skipped_media"] == 1                              # node_modules, venv, .git + promo.mp4
    assert rep["bytes_scanned"] < 50_000 and rep["patched_count"] >= 1 and rep["patched_only"] is True
    z = zipfile.ZipFile(rep["patched_zip_path"])
    assert "app.py" in z.namelist() and "node_modules/lib/index.js" not in z.namelist()
    assert rep["dependencies"]["total_vulnerabilities"] > 0


@posix_only
def test_local_folder_ignores_symlinks_escaping_the_root(site, tmp_path):
    from backend.project_audit import audit_folder
    outside = tmp_path / "outside"; outside.mkdir(); (outside / "secret.py").write_text(CODE)
    os.symlink(outside, site / "linked_dir")
    os.symlink(outside / "secret.py", site / "linked_file.py")
    rep = audit_folder(str(site))
    assert not any("secret" in f["file"] or "linked" in f["file"] for f in rep["files"]) and rep["skip_counts"]["skipped_links"] >= 2


def test_local_folder_refuses_dangerous_paths(tmp_path):
    from backend.scanners.stream_audit import check_local_folder
    root_path = Path(tmp_path.anchor or "/")
    candidates = [str(root_path), str(Path.home()), "relative/dir", "", str(tmp_path / "does-not-exist")]
    if os.name == "nt":
        candidates += [r"C:\Windows", r"C:\Windows\System32", r"C:\Program Files"]
    else:
        candidates += ["/etc", "/proc", "/usr/bin"]
    for bad in candidates:
        with pytest.raises(ValueError):
            check_local_folder(bad)
    f = tmp_path / "file.txt"; f.write_text("x")
    with pytest.raises(ValueError):
        check_local_folder(str(f))
    cred = tmp_path / ".ssh"; cred.mkdir()
    with pytest.raises(ValueError):
        check_local_folder(str(cred))
    assert check_local_folder(f'"{tmp_path}"') == tmp_path.resolve()                          # surrounding quotes tolerated


def test_local_folder_api_and_loopback_guard(client, site):
    r = client.post("/api/audit/local-folder", json={"path": str(site)})
    assert r.status_code == 200 and r.json()["totals"]["python_files"] == 1
    assert client.post("/api/audit/local-folder", json={"path": "/"}).status_code == 422
    from backend.main import _local_only
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as e:
        _local_only(SimpleNamespace(client=SimpleNamespace(host="203.0.113.9")))
    assert e.value.status_code == 403
    _local_only(SimpleNamespace(client=SimpleNamespace(host="127.0.0.1")))


def test_mcp_has_local_folder_tool(client, site):
    names = {t["name"] for t in client.get("/api/mcp/manifest").json()["tools"]}
    assert "audit_local_folder" in names
    from backend import tools
    assert tools.audit_local_folder(str(site))["totals"]["python_files"] == 1


# =========================================================================== demo samples
def test_demo_sample_react_jsx_has_the_three_advertised_flaws():
    from backend.scanners.frontend_scanner import scan_frontend
    rep = scan_frontend((DEMO / "vulnerable_react.jsx").read_text(), "vulnerable_react.jsx")
    rules = {f["rule_id"] for f in rep["findings"]}
    assert {"CG-FE-XSS-001", "CG-FE-STORE-001", "CG-FE-ENV-001"} <= rules
    assert any(f["rule_id"] == "CG-FE-ENV-001" and "REACT_APP_API_SECRET" in f["snippet"] for f in rep["findings"])
    assert "React" in rep["framework_hints"]


def test_demo_sample_pyc_is_genuine_bytecode_with_c2_and_sinks():
    from backend.demo_assets import pyc_matches_interpreter
    from backend.scanners.binary_rea_scanner import BinaryREAScanner
    data = (DEMO / "vulnerable_compiled.pyc").read_bytes()
    assert pyc_matches_interpreter() and data[2:4] == b"\r\n"
    r = BinaryREAScanner().analyze(data, "vulnerable_compiled.pyc", ai=False)
    assert r["info"]["disassembly_available"] and r["risk"]["verdict"] == "HIGH RISK"
    calls = {c["name"] for c in r["info"]["py_calls"]}
    assert {"eval", "exec", "system"} <= calls
    urls = [u["url"] for u in r["indicators"]["urls"]]
    assert "http://203.0.113.77:8443/gate.php" in urls and any("evil-c2.xyz" in u for u in urls)
    assert any(u["c2_suspicion"] for u in r["indicators"]["urls"]) and r["indicators"]["secrets"]
    assert any("Obfuscated loader" in f["title"] for f in r["triage"]["flags"])


def test_demo_assets_rebuild_pyc_when_python_version_differs():
    from backend.demo_assets import ensure_pyc, pyc_matches_interpreter
    p = DEMO / "vulnerable_compiled.pyc"
    good = p.read_bytes()
    try:
        p.write_bytes(b"\x01\x02" + good[2:])             # pretend it was built by another interpreter
        assert not pyc_matches_interpreter()
        ensure_pyc()
        assert pyc_matches_interpreter()
    finally:
        p.write_bytes(good)


def test_demo_zip_contents_and_audit():
    from backend.project_audit import audit_zip_path
    z = zipfile.ZipFile(DEMO / "vulnerable_fullstack_project.zip")
    names = set(z.namelist())
    for must in ("shop/backend/app.py", "shop/frontend/src/UserProfile.jsx", "shop/api/openapi.yaml", "shop/backend/requirements.txt", "shop/frontend/package.json"):
        assert must in names, must
    assert json.loads(z.read("shop/frontend/package.json"))["dependencies"]["lodash"] == "4.17.15"
    rep = audit_zip_path(DEMO / "vulnerable_fullstack_project.zip", "vulnerable_fullstack_project.zip")
    assert rep["totals"]["python_files"] == 1 and rep["totals"]["frontend_files"] == 1 and rep["totals"]["api_specs"] == 1 and rep["totals"]["dependency_files"] == 2
    assert rep["skip_counts"]["skipped_dirs"] == 1 and rep["skip_counts"]["skipped_media"] == 1
    app = next(f for f in rep["files"] if f["file"].endswith("app.py"))
    assert app["findings"] == 15 and app["verdict"] == "VERIFIED"
    assert rep["api_specs"][0]["score"] == 9 and rep["dependencies"]["total_vulnerabilities"] > 50


# =========================================================================== live API demo URL
def test_url_auditor_recognises_a_direct_spec_url():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    spec = json.dumps({"openapi": "3.0.1", "info": {"title": "Petstore-like", "version": "1"}, "paths": {"/pet/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}}}).encode()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path == "/api/v3/openapi.json":
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(spec)
            else:
                self.send_response(404); self.end_headers()
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from backend.scanners.web_auditor import audit_url
        a = audit_url(f"http://127.0.0.1:{srv.server_address[1]}/api/v3/openapi.json", allow_private=True)
        assert a["api_spec"]["path"] == "/api/v3/openapi.json" and a["openapi_report"]["title"] == "Petstore-like"
    finally:
        srv.shutdown()


def test_petstore_demo_url_live():
    try:
        socket.create_connection(("petstore3.swagger.io", 443), timeout=5).close()
    except OSError:
        pytest.skip("no internet access to petstore3.swagger.io")
    from backend.scanners.web_auditor import audit_url
    a = audit_url("https://petstore3.swagger.io/api/v3/openapi.json")
    assert a["status"] == 200 and a["api_spec"] and a["openapi_report"]["score"] <= 100 and a["tls"]["valid_chain"] in (True, False)


# =========================================================================== dashboard
def test_dashboard_demo_buttons_and_folder_input(site, monkeypatch):
    from streamlit.testing.v1 import AppTest
    import backend.scanners.web_auditor as W
    stub = {"url": "u", "final_url": "https://petstore3.swagger.io/api/v3/openapi.json", "redirect_chain": [], "status": 200, "elapsed_s": 0.1, "header_score": 40,
            "header_grade": "D", "header_checks": [{"severity": "HIGH", "title": "CSP missing", "detail": "d", "fix": "f", "header": "h"}],
            "tls": {"valid_chain": True, "protocol": "TLSv1.3", "cipher": "X", "issuer": "i", "expires": "2030-01-01", "days_left": 900, "findings": []},
            "technologies": [], "title": None, "api_spec": {"path": "/api/v3/openapi.json", "url": "u", "bytes": 5, "text": "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {}\n"},
            "openapi_report": None, "disclaimer": "d"}
    monkeypatch.setattr(W, "audit_url", lambda url, **k: stub)
    at = AppTest.from_file(str(ROOT / "frontend/app.py"), default_timeout=300).run()
    assert not at.exception
    labels = [b.label for b in at.button]
    for must in ("Vulnerable React JSX", "REA Binary (.pyc)", "Full-Stack ZIP Project", "Load Live API Demo URL", "Audit folder"):
        assert any(must in l for l in labels), must
    assert any("Scan Local Folder Path" in t.label for t in at.text_input)
    click = lambda text: next(b for b in at.button if text in b.label).click().run()
    click("Vulnerable React JSX")
    assert not at.exception and at.session_state["up_res"]["kind"] == "frontend" and at.session_state["up_res"]["report"]["summary"]["total"] >= 7
    click("REA Binary (.pyc)")
    assert not at.exception and at.session_state["up_res"]["kind"] == "binary" and at.session_state["up_res"]["report"]["info"]["format"] == "PYC"
    click("Full-Stack ZIP Project")
    assert not at.exception and at.session_state["up_res"]["kind"] == "zip" and at.session_state["up_res"]["report"]["verified_count"] == 1
    click("Load Live API Demo URL")
    assert not at.exception and at.session_state["target_url"] == "https://petstore3.swagger.io/api/v3/openapi.json"
    assert at.session_state["url_res"]["data"]["final_url"].endswith("openapi.json") and "openapi" in at.session_state["spec_input"]
    at.text_input(key="folder_path").set_value(str(site)).run()
    click("Audit folder")
    assert not at.exception and at.session_state["up_res"]["report"]["source"] == "local-folder"
    assert len(at.tabs) == 5
