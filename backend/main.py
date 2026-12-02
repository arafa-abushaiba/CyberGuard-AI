"""
CyberGuard AI - FastAPI backend (Phases 1-4).

Run:  uvicorn backend.main:app --port 8000        Docs: http://localhost:8000/docs
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, model_validator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

from backend import sentinel_monitor, tools  # noqa: E402
from backend.agents.healer import HealerUnavailable, get_engine  # noqa: E402
from backend.rag.threat_intel import get_threat_intel  # noqa: E402
from backend.scanners.openapi_auditor import SpecError  # noqa: E402
from backend.scanners.osv_scanner import OSVError  # noqa: E402
from backend.scanners.sast_scanner import SASTScanner  # noqa: E402

APP_VERSION = "2.0.0"
MAX_BODY_CHARS = 1_000_000

app = FastAPI(title="CyberGuard AI", version=APP_VERSION,
              description="Autonomous Self-Healing & Formal Verification Security System")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
                   allow_methods=["GET", "POST"], allow_headers=["*"])


@app.on_event("startup")
def _startup() -> None:
    """Make the threat-intel store usable immediately (bundled data) and refresh from CISA in the background."""
    try:
        get_threat_intel().start_background_refresh()
    except Exception:           # the API must still start if the vector store has a problem
        pass
    try:
        sentinel_monitor.start_background_loop(get_engine())   # no-op unless SENTINEL_BACKGROUND_LOOP=1
    except Exception:
        pass


def scan_root() -> Path:
    return Path(os.getenv("CYBERGUARD_SCAN_ROOT", str(PROJECT_ROOT))).resolve()


def safe_path(user_path: str) -> Path:
    root = scan_root()
    p = Path(user_path)
    p = (p if p.is_absolute() else root / p).resolve()
    if not p.is_relative_to(root):
        raise HTTPException(403, f"Path is outside the allowed scan root ({root}). Set CYBERGUARD_SCAN_ROOT to change it.")
    if not p.exists():
        raise HTTPException(404, f"Path not found: {user_path}")
    return p


# ------------------------------------------------------------------ schemas
class OSVRequest(BaseModel):
    requirements_text: Optional[str] = Field(None, max_length=MAX_BODY_CHARS)
    package_json_text: Optional[str] = Field(None, max_length=MAX_BODY_CHARS)
    requirements_path: Optional[str] = None
    package_json_path: Optional[str] = None
    include_threat_radar: bool = True
    ai: bool = True
    provider: str = "auto"

    @model_validator(mode="after")
    def _need_one(self):
        if not any([self.requirements_text, self.package_json_text, self.requirements_path, self.package_json_path]):
            raise ValueError("Provide requirements_text/package_json_text or requirements_path/package_json_path")
        return self


class SASTRequest(BaseModel):
    code: Optional[str] = Field(None, max_length=MAX_BODY_CHARS)
    filename: str = "snippet.py"
    path: Optional[str] = Field(None, description="File or directory inside the scan root")
    use_semgrep: bool = Field(False, description="Deprecated and ignored: the SAST engine is pure Python ast (no Semgrep).")

    @model_validator(mode="after")
    def _need_one(self):
        if (self.code is None) == (self.path is None):
            raise ValueError("Provide exactly one of 'code' or 'path'")
        return self


class OpenAPIRequest(BaseModel):
    spec_text: Optional[str] = Field(None, max_length=MAX_BODY_CHARS, description="openapi.json / swagger.yaml content")
    spec_path: Optional[str] = None
    ai: bool = True
    provider: str = "auto"

    @model_validator(mode="after")
    def _need_one(self):
        if not (self.spec_text or self.spec_path):
            raise ValueError("Provide spec_text or spec_path")
        return self


class HealRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=MAX_BODY_CHARS)
    language: str = "python"
    filename: str = "snippet.py"
    findings: Optional[list[dict]] = None
    description: Optional[str] = Field(None, max_length=5000)
    provider: Literal["auto", "gemini", "groq", "offline"] = "auto"
    verify: bool = True


class HealVerifyRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=MAX_BODY_CHARS)
    filename: str = "snippet.py"
    provider: Literal["auto", "gemini", "groq", "offline"] = "auto"
    max_iterations: int = Field(3, ge=1, le=3)


class VerifyRequest(BaseModel):
    original: str = Field(..., min_length=1, max_length=MAX_BODY_CHARS)
    patched: str = Field(..., min_length=1, max_length=MAX_BODY_CHARS)
    filename: str = "snippet.py"


class CertificateCheck(BaseModel):
    certificate: dict


class IntelSearch(BaseModel):
    query: str = Field(..., min_length=2, max_length=300)
    limit: int = Field(5, ge=1, le=25)


class SentinelTargetRequest(BaseModel):
    kind: Literal["website", "folder"]
    value: str = Field(..., min_length=1, max_length=2000)
    label: Optional[str] = Field(None, max_length=160)
    interval_seconds: int = Field(300, ge=30, le=86400)


class SentinelCheckNowRequest(BaseModel):
    target_id: Optional[str] = None
    provider: str = "auto"


class SentinelAnalyzeLogsRequest(BaseModel):
    log_text: str = Field(..., min_length=1, max_length=MAX_BODY_CHARS)
    target_id: Optional[str] = None
    target_label: Optional[str] = Field(None, max_length=160)
    provider: str = "auto"


class MCPCall(BaseModel):
    tool: str
    arguments: dict = {}


# ------------------------------------------------------------------ system
@app.get("/health", tags=["system"])
def health() -> dict:
    eng = get_engine()
    try:
        intel = get_threat_intel().stats()
        intel_info = {"entries": intel["count"], "source": intel["source"], "catalog_version": intel["catalog_version"]}
    except Exception as exc:
        intel_info = {"error": str(exc)[:200]}
    return {"status": "ok", "version": APP_VERSION, "llm": eng.status(), "threat_intel": intel_info,
            "semgrep_required": False, "scan_root": str(scan_root())}


# ------------------------------------------------------------------ scanners
@app.post("/api/scan/osv", tags=["scanners"])
def scan_osv(req: OSVRequest) -> dict:
    req_text, pkg_text = req.requirements_text, req.package_json_text
    try:
        if req.requirements_path:
            req_text = safe_path(req.requirements_path).read_text(encoding="utf-8", errors="replace")
        if req.package_json_path:
            pkg_text = safe_path(req.package_json_path).read_text(encoding="utf-8", errors="replace")
        return tools.scan_dependencies(req_text or "", pkg_text or "", req.include_threat_radar, req.ai, req.provider)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    except OSVError as exc:
        raise HTTPException(502, f"{exc} (and no cached data is available for these packages)")


@app.post("/api/scan/sast", tags=["scanners"])
def scan_sast(req: SASTRequest) -> dict:
    scanner = SASTScanner(use_semgrep=req.use_semgrep)
    if req.code is not None:
        findings = scanner.scan(source=req.code, filename=req.filename)
        files = [req.filename]
    else:
        findings = scanner.scan(path=safe_path(req.path))  # type: ignore[arg-type]
        files = sorted({f.file for f in findings})
    return {"summary": scanner.summarize(findings), "findings": [f.to_dict() for f in findings], "sarif": scanner.to_sarif(findings, files)}


@app.post("/api/scan/openapi", tags=["scanners"])
def scan_openapi(req: OpenAPIRequest) -> dict:
    text = req.spec_text or safe_path(req.spec_path).read_text(encoding="utf-8", errors="replace")  # type: ignore[arg-type]
    try:
        return tools.audit_openapi(text, req.ai, req.provider)
    except SpecError as exc:
        raise HTTPException(422, str(exc))


# ------------------------------------------------------------------ healing & verification
@app.post("/api/heal", tags=["healer"])
def heal(req: HealRequest) -> dict:
    try:
        return get_engine().heal(code=req.code, language=req.language, filename=req.filename, findings=req.findings,
                                 description=req.description, provider=req.provider, verify=req.verify)
    except HealerUnavailable as exc:
        raise HTTPException(503, {"error": str(exc), "attempts": exc.attempts})


@app.post("/api/heal-verify", tags=["healer"])
def heal_verify(req: HealVerifyRequest) -> dict:
    try:
        import ast as _ast
        _ast.parse(req.code)
        return tools.heal_and_verify(req.code, req.filename, req.provider, req.max_iterations)
    except HealerUnavailable as exc:
        raise HTTPException(503, {"error": str(exc), "attempts": exc.attempts})
    except SyntaxError as exc:
        raise HTTPException(422, f"Python syntax error: {exc.msg} (line {exc.lineno})")


@app.post("/api/verify", tags=["healer"])
def verify(req: VerifyRequest) -> dict:
    try:
        return tools.verify_patch(req.original, req.patched, req.filename)
    except SyntaxError as exc:
        raise HTTPException(422, f"Python syntax error: {exc.msg} (line {exc.lineno})")


@app.post("/api/verify/check-certificate", tags=["healer"])
def check_certificate(req: CertificateCheck) -> dict:
    return tools.check_certificate(req.certificate)


# ------------------------------------------------------------------ threat intelligence
@app.get("/api/threat-intel/stats", tags=["threat-intel"])
def intel_stats() -> dict:
    return get_threat_intel().stats()


@app.post("/api/threat-intel/search", tags=["threat-intel"])
def intel_search(req: IntelSearch) -> dict:
    return tools.search_threat_intel(req.query, req.limit)


@app.get("/api/sentinel/targets", tags=["sentinel"])
def sentinel_list_targets() -> dict:
    return {"targets": sentinel_monitor.list_targets(), "background_loop_running": sentinel_monitor.background_loop_running()}


@app.post("/api/sentinel/targets", tags=["sentinel"])
def sentinel_add_target(req: SentinelTargetRequest) -> dict:
    try:
        return sentinel_monitor.add_target(req.kind, req.value, req.label, req.interval_seconds)
    except sentinel_monitor.SentinelError as exc:
        raise HTTPException(422, str(exc))


@app.delete("/api/sentinel/targets/{target_id}", tags=["sentinel"])
def sentinel_remove_target(target_id: str) -> dict:
    ok = sentinel_monitor.remove_target(target_id)
    if not ok:
        raise HTTPException(404, f"no watchlist target with id '{target_id}'")
    return {"removed": True, "target_id": target_id}


@app.post("/api/sentinel/check-now", tags=["sentinel"])
def sentinel_check_now(req: SentinelCheckNowRequest) -> dict:
    """Run a Sentinel sweep immediately. With `target_id`, sweeps only that target; otherwise sweeps
    every enabled target on the watchlist regardless of its interval."""
    engine = get_engine()
    if req.target_id:
        target = sentinel_monitor.get_target(req.target_id)
        if not target:
            raise HTTPException(404, f"no watchlist target with id '{req.target_id}'")
        alerts = sentinel_monitor.sweep_target(target, engine, req.provider)
        return {"targets_checked": 1, "alerts_created": alerts}
    return sentinel_monitor.sweep_all(engine, req.provider, only_due=False)


@app.post("/api/sentinel/analyze-logs", tags=["sentinel"])
def sentinel_analyze_logs(req: SentinelAnalyzeLogsRequest) -> dict:
    """Analyse a pasted/uploaded (or simulated) access-log slice for brute-force logins, path-traversal/
    .env probing, SQLi/XSS payloads and IP request spikes; builds and persists an AI Incident Alert when
    anomalies are found."""
    result = sentinel_monitor.analyze_log_text(req.log_text)
    target = sentinel_monitor.get_target(req.target_id) if req.target_id else None
    alert = None
    if result["anomalies"]:
        target_ctx = target or {"label": req.target_label or "pasted log", "value": req.target_label or "", "kind": "log"}
        report = sentinel_monitor.build_incident_report("LOG_ANOMALY", target_ctx, result["anomalies"], [], get_engine(), req.provider)
        alert = sentinel_monitor.record_alert("LOG_ANOMALY", target_ctx, report,
                                              extra_severity=sentinel_monitor.worst_anomaly_severity(result["anomalies"]),
                                              anomalies=result["anomalies"])
    return {**result, "alert": alert}


@app.get("/api/sentinel/alerts", tags=["sentinel"])
def sentinel_list_alerts(limit: int = 100, unacknowledged_only: bool = False) -> dict:
    return {"alerts": sentinel_monitor.list_alerts(limit, unacknowledged_only)}


@app.post("/api/sentinel/alerts/{alert_id}/ack", tags=["sentinel"])
def sentinel_ack_alert(alert_id: str) -> dict:
    ok = sentinel_monitor.acknowledge_alert(alert_id)
    if not ok:
        raise HTTPException(404, f"no alert with id '{alert_id}'")
    return {"acknowledged": True, "alert_id": alert_id}


@app.post("/api/threat-intel/refresh", tags=["threat-intel"])
def intel_refresh() -> dict:
    """Force a live download from CISA; falls back to cached / bundled data (and says so) when offline.
    Also kicks off a background Sentinel sweep (non-blocking) so every watched target is immediately
    cross-referenced against whatever just changed in the catalog."""
    result = get_threat_intel().refresh(force=True)
    try:
        import threading as _threading
        _threading.Thread(target=sentinel_monitor.sweep_all, args=(get_engine(),), daemon=True).start()
    except Exception:
        pass
    return result


# ------------------------------------------------------------------ MCP
# ------------------------------------------------------------------ uploads, binaries, web & GitHub audits
class UploadRequest(BaseModel):
    filename: str = Field(..., min_length=1, max_length=260)
    content_b64: str = Field(..., min_length=1)
    ai: bool = True
    provider: str = "auto"


class FrontendRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=2_000_000)
    filename: str = "app.jsx"
    ai: bool = True
    provider: str = "auto"


class URLRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=2000)
    ai: bool = True
    provider: str = "auto"
    mode: str = Field("passive", pattern="^(passive|playbook)$")
    authorized: bool = Field(False, description='Must be true for mode="playbook": explicit confirmation the caller is authorized to test this target.')


def _run(fn, *a, **k):
    from backend.scanners.web_auditor import AuditError
    try:
        return fn(*a, **k)
    except AuditError as exc:
        raise HTTPException(400, str(exc))
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.post("/api/analyze/upload", tags=["uploads"])
def analyze_upload(req: UploadRequest) -> dict:
    """Route an uploaded file by type: .py -> SAST, JS/TS/HTML -> frontend scanner, binaries -> REA, .zip -> batch project audit."""
    from backend import project_audit
    data = _run(project_audit.b64_to_bytes, req.content_b64)
    return _run(project_audit.analyze_upload, req.filename, data, get_engine(), req.ai, req.provider)


@app.post("/api/analyze/upload-stream", tags=["uploads"])
async def analyze_upload_stream(request: Request, filename: str, ai: bool = True, provider: str = "auto") -> dict:
    """Raw-body upload (up to 1 GB): the body is streamed chunk by chunk into a private temp file on disk - never held in RAM -
    then analysed from disk (ZIPs are read member by member) and the temp file is deleted."""
    from starlette.concurrency import run_in_threadpool
    from backend import project_audit
    from backend.scanners import stream_audit as SA
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > SA.MAX_UPLOAD_BYTES:
        raise HTTPException(413, "upload exceeds the 1 GB limit")
    name = os.path.basename(filename.replace("\\", "/")) or "upload.bin"
    up = SA.TempUpload(SA.ext_of(name), SA.MAX_UPLOAD_BYTES)
    try:
        async for chunk in request.stream():
            up.write(chunk)
        up.close()
        if up.size == 0:
            raise HTTPException(422, "empty upload")
        return await run_in_threadpool(project_audit.analyze_path, up.path, name, get_engine(), ai, provider)
    except SA.UploadTooLarge as exc:
        raise HTTPException(413, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    finally:
        up.discard()


def _local_only(request: Request) -> None:
    host = (request.client.host if request.client else "")
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(403, "local folder audits are only allowed from this computer")
    if os.getenv("CYBERGUARD_ALLOW_LOCAL_AUDIT", "1") == "0":
        raise HTTPException(403, "local folder audits are disabled (CYBERGUARD_ALLOW_LOCAL_AUDIT=0)")


class FolderRequest(BaseModel):
    path: str = Field(..., min_length=2, max_length=1000)
    ai: bool = True
    provider: str = "auto"


@app.post("/api/audit/local-folder", tags=["uploads"])
async def audit_local_folder(req: FolderRequest, request: Request) -> dict:
    """Audit a folder directly from disk (zero upload). Refuses drive roots, system and credential folders; never modifies originals."""
    from starlette.concurrency import run_in_threadpool
    from backend import project_audit
    _local_only(request)
    try:
        return await run_in_threadpool(project_audit.audit_folder, req.path, get_engine(), req.ai, req.provider)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/api/download/{rid}", tags=["uploads"])
def download_result(rid: str):
    """Download a patched archive produced by a large audit (served from disk)."""
    from fastapi.responses import FileResponse
    from backend.scanners import stream_audit as SA
    p = SA.result_path(rid)
    if p is None:
        raise HTTPException(404, "result not found or expired")
    return FileResponse(p, media_type="application/zip", filename="cyberguard_patched.zip")


@app.post("/api/scan/binary", tags=["uploads"])
def scan_binary(req: UploadRequest) -> dict:
    from backend import project_audit
    from backend.scanners.binary_rea_scanner import BinaryREAScanner
    data = _run(project_audit.b64_to_bytes, req.content_b64)
    return _run(BinaryREAScanner(get_engine()).analyze, data, req.filename, req.ai, req.provider)


@app.post("/api/scan/frontend", tags=["uploads"])
def scan_frontend_endpoint(req: FrontendRequest) -> dict:
    from backend.scanners.frontend_scanner import ai_harden_frontend, scan_frontend
    rep = scan_frontend(req.code, req.filename)
    rep["ai"] = ai_harden_frontend(req.code, req.filename, rep, get_engine() if req.ai else None, req.provider)
    return rep


@app.post("/api/audit/url", tags=["web"])
def audit_url_endpoint(req: URLRequest) -> dict:
    from backend.scanners import web_auditor
    return _run(web_auditor.audit_url, req.url, ai=req.ai, engine=get_engine() if req.ai else None, provider=req.provider, mode=req.mode, authorized=req.authorized)


@app.post("/api/audit/github", tags=["web"])
def audit_github_endpoint(req: URLRequest) -> dict:
    from backend import project_audit
    from backend.scanners import web_auditor
    got = _run(web_auditor.fetch_github, req.url)
    res = _run(project_audit.analyze_upload, got["filename"], got["data"], get_engine())
    res["source_url"] = got["source_url"]
    return res


@app.get("/api/mcp/manifest", tags=["mcp"])
def mcp_manifest() -> dict:
    return tools.build_manifest(APP_VERSION)


@app.post("/api/mcp/call", tags=["mcp"])
def mcp_call(req: MCPCall) -> dict:
    if req.tool not in tools.TOOL_INDEX:
        raise HTTPException(404, f"unknown tool '{req.tool}'")
    try:
        return {"tool": req.tool, "result": tools.call_tool(req.tool, req.arguments)}
    except TypeError as exc:
        raise HTTPException(422, f"invalid arguments: {exc}")
    except (SpecError, ValueError) as exc:
        raise HTTPException(422, str(exc))
    except OSVError as exc:
        raise HTTPException(502, str(exc))
    except HealerUnavailable as exc:
        raise HTTPException(503, str(exc))
