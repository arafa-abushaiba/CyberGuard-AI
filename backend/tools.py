"""
Single source of truth for every capability CyberGuard AI exposes.

The same registry feeds (a) the MCP server (`backend/mcp_server.py`), (b) the
`/api/mcp/manifest` and `/api/mcp/call` HTTP endpoints, so the three surfaces can never drift apart.
"""
from __future__ import annotations

from typing import Any, Callable

import os
from pathlib import Path

from backend.agents.healer import get_engine
from backend import project_audit
from backend.scanners.binary_rea_scanner import BinaryREAScanner
from backend.scanners.frontend_scanner import scan_frontend
from backend.scanners import web_auditor
from backend.rag.threat_intel import get_threat_intel
from backend.scanners.openapi_auditor import OpenAPIAuditor
from backend.scanners.osv_scanner import OSVScanner
from backend.scanners.sast_scanner import SASTScanner
from backend.verifier.formal_verifier import FormalVerifier, verify_certificate


def scan_dependencies(requirements_text: str = "", package_json_text: str = "", include_threat_radar: bool = True,
                      ai: bool = True, provider: str = "auto") -> dict:
    from backend.scanners.osv_scanner import ai_exploitability_brief
    report = OSVScanner().scan_manifests(requirements_text or None, package_json_text or None)
    if include_threat_radar:
        report["threat_radar"] = get_threat_intel().radar(report)
    report["ai_exploitability_brief"] = ai_exploitability_brief(report, get_engine() if ai else None, provider)
    return report


def scan_code(code: str, filename: str = "snippet.py") -> dict:
    s = SASTScanner(use_semgrep=False)
    findings = s.scan(source=code, filename=filename)
    return {"summary": s.summarize(findings), "findings": [f.to_dict() for f in findings], "sarif": s.to_sarif(findings, [filename])}


def audit_openapi(spec_text: str, ai: bool = True, provider: str = "auto") -> dict:
    return OpenAPIAuditor().audit(spec_text, ai=ai, engine=get_engine() if ai else None, provider=provider)


def heal_code(code: str, filename: str = "snippet.py", provider: str = "auto") -> dict:
    return get_engine().heal(code, filename=filename, provider=provider)


def heal_and_verify(code: str, filename: str = "snippet.py", provider: str = "auto", max_iterations: int = 3) -> dict:
    return FormalVerifier().heal_and_verify(code, get_engine(), filename=filename, provider=provider, max_iterations=max(1, min(int(max_iterations), 3)))


def verify_patch(original: str, patched: str, filename: str = "snippet.py") -> dict:
    return FormalVerifier().verify(original, patched, filename).to_dict()


def check_certificate(certificate: dict) -> dict:
    return {"valid": verify_certificate(certificate), "certificate_hash": certificate.get("certificate_hash")}


def search_threat_intel(query: str, limit: int = 5) -> dict:
    ti = get_threat_intel()
    return {"query": query, "results": ti.search(query, limit), "source": ti.stats()["source"]}


def threat_intel_status() -> dict:
    return get_threat_intel().stats()


# ---- reverse engineering / frontend / web / project tools --------------------------------
def _scan_root() -> Path:
    return Path(os.getenv("CYBERGUARD_SCAN_ROOT", str(Path(__file__).resolve().parents[1]))).resolve()


def reverse_engineer_binary(file_path: str = "", content_base64: str = "", filename: str = "", ai: bool = True, provider: str = "auto") -> dict:
    """REA agent: static triage of .exe/.dll/.so/.elf/.pyc (never executes the sample)."""
    if content_base64:
        data, name = project_audit.b64_to_bytes(content_base64), filename or "sample.bin"
    elif file_path:
        root = _scan_root()
        p = Path(file_path)
        p = (p if p.is_absolute() else root / p).resolve()
        if not p.is_relative_to(root):
            raise PermissionError(f"path escapes the allowed scan root ({root}); pass content_base64 instead or set CYBERGUARD_SCAN_ROOT")
        data, name = p.read_bytes(), p.name
    else:
        raise ValueError("provide file_path or content_base64")
    return BinaryREAScanner(get_engine()).analyze(data, name, ai=ai, provider=provider)


def scan_frontend_code(code: str, filename: str = "app.jsx", ai: bool = True, provider: str = "auto") -> dict:
    from backend.scanners.frontend_scanner import ai_harden_frontend
    rep = scan_frontend(code, filename)
    rep["ai"] = ai_harden_frontend(code, filename, rep, get_engine() if ai else None, provider)
    return rep


def audit_website(url: str, ai: bool = True, provider: str = "auto", mode: str = "passive", authorized: bool = False) -> dict:
    """mode: 'passive' (default, safe recon only) or 'playbook' (also generates a read-only manual-testing checklist with curl commands - "
    "requires authorized=True, the explicit legal-authorization confirmation). Never sends any exploit payload."""
    return web_auditor.audit_url(url, ai=ai, engine=get_engine() if ai else None, provider=provider, mode=mode, authorized=authorized)


def audit_github_source(url: str) -> dict:
    got = web_auditor.fetch_github(url)
    res = project_audit.analyze_upload(got["filename"], got["data"], get_engine())
    res["source_url"] = got["source_url"]
    if res.get("kind") == "zip":
        res["report"].pop("patched_zip_b64", None)
    return res


def audit_local_folder(path: str, ai: bool = True, provider: str = "auto") -> dict:
    """Audit a project folder directly from disk (no upload; originals untouched; system/credential folders refused)."""
    rep = project_audit.audit_folder(path, get_engine(), ai, provider)
    rep["patched_zip_note"] = "patched files archive saved on disk at: " + str(rep.get("patched_zip_path"))
    return rep


def audit_project_zip(content_base64: str, filename: str = "project.zip", ai: bool = True, provider: str = "auto") -> dict:
    rep = project_audit.audit_zip(project_audit.b64_to_bytes(content_base64), filename, get_engine(), ai, provider)
    rep["patched_zip_b64"] = f"<{len(rep['patched_zip_b64'])} base64 chars omitted over MCP; use the dashboard or POST /api/analyze/upload>"
    return rep


def _obj(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


S = {"type": "string"}
TOOLS: list[dict[str, Any]] = [
    {"name": "scan_dependencies", "handler": scan_dependencies,
     "description": "Scan requirements.txt / package.json contents against the live OSV.dev database (CVEs, CVSS, fixed versions), cross-check with the CISA KEV "
                    "catalog, and generate a Gemini 3.5 Flash Exploitability & Upgrade Priority Brief (deterministic fallback if offline).",
     "inputSchema": _obj({"requirements_text": S, "package_json_text": S, "include_threat_radar": {"type": "boolean"}, "ai": {"type": "boolean"},
                         "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, [])},
    {"name": "scan_code", "handler": scan_code,
     "description": "Static security audit of Python source (SQLi, command injection, secrets, deserialization, path traversal, broken access control). Returns SARIF 2.1.0.",
     "inputSchema": _obj({"code": S, "filename": S}, ["code"])},
    {"name": "audit_openapi", "handler": audit_openapi,
     "description": "Audit an OpenAPI 3.x / Swagger 2.0 document (JSON or YAML text) against the OWASP API Top 10; returns a 0-100 score, findings, a hardened spec, "
                    "CISA KEV matches, and a Gemini 3.5 Flash AI Threat & Business-Logic Report (deterministic fallback if offline).",
     "inputSchema": _obj({"spec_text": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, ["spec_text"])},
    {"name": "heal_code", "handler": heal_code,
     "description": "Generate a security patch (Gemini -> Groq -> offline rule engine) with analysis, explanation and diff summary.",
     "inputSchema": _obj({"code": S, "filename": S, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, ["code"])},
    {"name": "heal_and_verify", "handler": heal_and_verify,
     "description": "Heal vulnerable code, then formally verify the patch with Z3 invariant proofs and an exploit sandbox (up to 3 self-correction iterations). Returns a SHA-256 sealed VerificationCertificate.",
     "inputSchema": _obj({"code": S, "filename": S, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]},
                          "max_iterations": {"type": "integer", "minimum": 1, "maximum": 3}}, ["code"])},
    {"name": "verify_patch", "handler": verify_patch,
     "description": "Formally verify a given original/patched code pair (Z3 proofs + exploit sandbox) and return a certificate.",
     "inputSchema": _obj({"original": S, "patched": S, "filename": S}, ["original", "patched"])},
    {"name": "check_certificate", "handler": check_certificate,
     "description": "Recompute the SHA-256 seal of a VerificationCertificate to detect tampering.",
     "inputSchema": _obj({"certificate": {"type": "object"}}, ["certificate"])},
    {"name": "search_threat_intel", "handler": search_threat_intel,
     "description": "Semantic + keyword search of the CISA Known Exploited Vulnerabilities catalog (local ChromaDB store; works offline).",
     "inputSchema": _obj({"query": S, "limit": {"type": "integer", "minimum": 1, "maximum": 25}}, ["query"])},
    {"name": "threat_intel_status", "handler": threat_intel_status,
     "description": "Statistics of the local threat-intelligence store (data source: live/cache/bundled, top vendors, ransomware-linked CVEs).",
     "inputSchema": _obj({}, [])},

    {"name": "reverse_engineer_binary", "handler": reverse_engineer_binary,
     "description": "Autonomous Reverse Engineering Agent: static triage of PE (.exe/.dll), ELF (.so/.elf) and compiled Python (.pyc). Header/section entropy (packer detection), exploit-mitigation flags, "
                    "dangerous native sinks (strcpy, sprintf, system, WinExec, eval...), Python bytecode disassembly (dis+marshal in an isolated process), hard-coded secrets and C2 URLs, risk score and an "
                    "AI decompilation + remediation report. The sample is never executed.",
     "inputSchema": _obj({"file_path": S, "content_base64": S, "filename": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, [])},
    {"name": "scan_frontend_code", "handler": scan_frontend_code,
     "description": "Scan React/JS/TS/HTML source for XSS sinks (dangerouslySetInnerHTML, innerHTML, eval), open redirects, token storage, missing SRI and hard-coded secrets. "
                    "Also runs a Gemini 3.5 Flash (Groq fallback) deep contextual review that returns a bespoke diagnosis and a fully AI-patched file.",
     "inputSchema": _obj({"code": S, "filename": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, ["code"])},
    {"name": "audit_website", "handler": audit_website,
     "description": "Audit of a live https:// site: security headers (HSTS, CSP, X-Frame-Options, leaks), cookies, CORS, TLS, stack fingerprints, extracted forms/script "
                    "endpoints, CISA KEV matches, automatic OpenAPI audit if a spec is exposed, and a Gemini 3.5 Flash AI Threat & Business-Logic Report. Blocks "
                    "private/loopback targets. mode='playbook' (requires authorized=true, an explicit legal-authorization confirmation) additionally returns a "
                    "strictly read-only Manual Pentest Verification Checklist (curl + Burp Suite steps) tailored to the discovered forms/endpoints - nothing is "
                    "ever executed or injected by this tool.",
     "inputSchema": _obj({"url": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]},
                         "mode": {"type": "string", "enum": ["passive", "playbook"]}, "authorized": {"type": "boolean"}}, ["url"])},
    {"name": "audit_github_source", "handler": audit_github_source,
     "description": "Fetch a GitHub file URL, raw URL, gist or whole repository and audit it with the matching engine (SAST / frontend / REA / project batch).",
     "inputSchema": _obj({"url": S}, ["url"])},
    {"name": "audit_local_folder", "handler": audit_local_folder,
     "description": "Audit a local project folder directly from disk (multi-GB projects, zero upload): skips node_modules/.git/venv/__pycache__/media, follows no symlinks, "
                    "refuses drive roots and system/credential folders, never modifies originals; patched files are written to a separate archive. Produces a Gemini 3.5 Flash "
                    "cross-file attack-chain & architectural remediation report (deterministic fallback if offline).",
     "inputSchema": _obj({"path": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, ["path"])},
    {"name": "audit_project_zip", "handler": audit_project_zip,
     "description": "Batch-audit a whole project ZIP (base64): SAST + auto-patch + Z3 verification for Python, frontend scan, binary triage, dependency CVEs + CISA KEV, OpenAPI specs. "
                    "Produces a Gemini 3.5 Flash cross-file attack-chain & architectural remediation report (deterministic fallback if offline).",
     "inputSchema": _obj({"content_base64": S, "filename": S, "ai": {"type": "boolean"}, "provider": {"type": "string", "enum": ["auto", "gemini", "groq", "offline"]}}, ["content_base64"])},
]
TOOL_INDEX = {t["name"]: t for t in TOOLS}


def call_tool(name: str, arguments: dict | None = None) -> Any:
    if name not in TOOL_INDEX:
        raise KeyError(f"unknown tool '{name}'")
    return TOOL_INDEX[name]["handler"](**(arguments or {}))


def build_manifest(version: str = "1.0.0") -> dict:
    return {
        "name": "cyberguard-ai", "version": version, "protocol": "Model Context Protocol (MCP)",
        "description": "Autonomous self-healing & formal verification security toolkit.",
        "transports": [{"type": "stdio", "command": "python", "args": ["-m", "backend.mcp_server"]}],
        "client_config_example": {"mcpServers": {"cyberguard-ai": {"command": "python", "args": ["-m", "backend.mcp_server"], "cwd": "<path to CyberGuard_AI>"}}},
        "http_bridge": {"call": "POST /api/mcp/call", "body": {"tool": "<name>", "arguments": {}}},
        "tools": [{"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]} for t in TOOLS],
    }
