"""
Upload router + multi-file project auditor.

    analyze_upload(filename, data)   routes one uploaded file by type:
        .py                         -> SAST (the UI / API then runs heal + Z3 formal verification)
        .js .jsx .ts .tsx .html ... -> frontend XSS / secret scanner
        .exe .dll .so .elf .pyc     -> reverse-engineering agent
        .zip                        -> audit_zip(): whole-project batch audit with patched ZIP output
        requirements.txt/package.json/openapi spec -> returned for the dependency / API auditors

ZIP handling is memory-only (nothing is extracted to disk) and hardened against zip-slip, symlinks,
zip bombs (entry count / total size / compression ratio caps).
"""
from __future__ import annotations

import ast
import base64
import io
import json
import re
import stat
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from backend.agents.rule_patcher import RulePatcher
from backend.scanners.binary_rea_scanner import SUPPORTED_EXT as BIN_EXT, BinaryREAScanner, detect_format
from backend.scanners.frontend_scanner import FRONTEND_EXT, ai_harden_frontend, autofix_frontend, scan_frontend
from backend.scanners.sast_scanner import SASTScanner
from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended
from backend.rag.enrich import kev_matches_for, kev_prompt_block
from backend.scanners import stream_audit as SA
from backend.scanners.stream_audit import SKIP_DIRS

_ROUTE_DECORATOR = re.compile(
    r"@\w+\.route\(\s*['\"]([^'\"]+)['\"](?:[^)]*methods\s*=\s*\[([^\]]*)\])?.*?\)\s*\n\s*(?:async\s+)?def\s+(\w+)|"
    r"@\w+\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"].*?\)\s*\n\s*(?:async\s+)?def\s+(\w+)", re.S)
_ENV_CONFIG_PAT = re.compile(
    r"os\.environ(?:\.get)?\s*\[?\s*['\"](\w+)['\"]\]?|os\.getenv\s*\(\s*['\"](\w+)['\"]|"
    r"\b(\w*(?:SECRET|PASSWORD|PASSWD|API_?KEY|TOKEN|DEBUG)\w*)\s*=\s*(.+)", re.IGNORECASE)
_TAINT_SOURCE_PAT = re.compile(r"request\.(?:args|form|values|json|data|files|headers|cookies)\b|sys\.argv\b|input\s*\(")


def extract_routes(code: str, filename: str) -> list[dict]:
    """Flask/FastAPI route-decorator -> handler-function mapping (route-to-handler map)."""
    out = []
    for m in _ROUTE_DECORATOR.finditer(code):
        if m.group(1):
            path, methods, handler = m.group(1), (m.group(2) or "GET").replace("'", "").replace('"', "").strip(), m.group(3)
        else:
            path, methods, handler = m.group(5), m.group(4).upper(), m.group(6)
        out.append({"file": filename, "route": path, "methods": methods, "handler": handler})
    return out[:40]


def extract_config_env_exposures(code: str, filename: str) -> list[dict]:
    """Config/secret-looking environment-variable reads and hardcoded sensitive-looking assignments."""
    out, seen = [], set()
    for m in _ENV_CONFIG_PAT.finditer(code):
        name = m.group(1) or m.group(2) or m.group(3)
        if not name or name in seen:
            continue
        seen.add(name)
        line = code.count("\n", 0, m.start()) + 1
        kind = "env_var" if (m.group(1) or m.group(2)) else "hardcoded_assignment"
        out.append({"file": filename, "name": name, "kind": kind, "line": line})
    return out[:30]


def extract_taint_source_usage(code: str, filename: str) -> list[str]:
    """Which raw-input taint sources (request.args/form/json, sys.argv, input()) this file reads from -
    used to correlate multi-file taint paths (e.g. the same request.form key read in two files)."""
    return sorted({m.group().split("(")[0] for m in _TAINT_SOURCE_PAT.finditer(code)})


def extract_call_graph_edges(code: str, filename: str) -> list[str]:
    """Intra-file function-call edges (function -> callee), qualified with the module for names that come
    from an import, so cross-file edges are visible when the imported module is another audited file."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imports[(a.asname or a.name.split(".")[0])] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                imports[(a.asname or a.name)] = f"{node.module}.{a.name}"
    edges: list[str] = []

    def callee_name(call: ast.Call) -> Optional[str]:
        f = call.func
        if isinstance(f, ast.Name):
            return imports.get(f.id, f.id)
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
            base = imports.get(f.value.id, f.value.id)
            return f"{base}.{f.attr}"
        return None

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    callee = callee_name(child)
                    if callee:
                        edges.append(f"{filename}:{node.name} -> {callee}")
    return edges[:60]


MAX_RATIO = 200
LIMITS_SMALL = {"max_entries": 1500, "max_declared": 60 * 1024 * 1024, "max_read": 60 * 1024 * 1024, "time_s": 300.0}          # in-memory (small base64 uploads)
LIMITS_LARGE = {"max_entries": 300_000, "max_declared": None, "max_read": 1024 * 1024 * 1024, "time_s": 1500.0}              # disk-streamed (up to 1 GB archives / folders)
PATCHED_ONLY_ABOVE = 200 * 1024 * 1024        # bigger projects: the patched ZIP contains only changed files + report
VERIFY_BUDGET_S, VERIFY_MAX_FILES, VERIFY_MAX_BYTES = 70.0, 8, 250_000
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def b64_to_bytes(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=False)
    except Exception as exc:
        raise ValueError("content is not valid base64") from exc


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, UnicodeError):
            continue
    return data.decode("utf-8", "replace")


def _sast(code: str, filename: str) -> dict:
    s = SASTScanner()
    findings = s.scan(source=code, filename=filename)
    return {"summary": s.summarize(findings), "findings": [f.to_dict() for f in findings], "sarif": s.to_sarif(findings, [filename])}


def classify(filename: str, data: bytes) -> str:
    name = filename.lower().rsplit("/", 1)[-1]
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if ext == ".zip" or data[:4] == b"PK\x03\x04":
        return "zip"
    if ext in BIN_EXT or detect_format(data, filename) != "UNKNOWN":
        return "binary"
    if ext == ".py":
        return "python"
    if ext in FRONTEND_EXT:
        return "frontend"
    if name in ("requirements.txt",) or re.fullmatch(r"requirements[\w.\-]*\.txt", name):
        return "requirements"
    if name == "package.json":
        return "package_json"
    if ext in (".json", ".yaml", ".yml"):
        head = _decode(data[:4000])
        if re.search(r'"(?:openapi|swagger)"\s*:|^\s*(?:openapi|swagger)\s*:', head, re.M):
            return "openapi"
    return "unsupported"


def analyze_upload(filename: str, data: bytes, engine: Any = None, ai: bool = True, provider: str = "auto") -> dict[str, Any]:
    kind = classify(filename, data)
    if kind == "python":
        code = _decode(data)
        try:
            ast.parse(code)
        except SyntaxError as exc:
            raise ValueError(f"Python syntax error: {exc.msg} (line {exc.lineno})")
        return {"kind": "python", "filename": filename, "code": code, "sast": _sast(code, filename), "next_step": "heal-verify (Z3 + exploit sandbox)"}
    if kind == "frontend":
        code = _decode(data)
        fixed, applied = autofix_frontend(code)
        rep = scan_frontend(code, filename)
        ai_report = ai_harden_frontend(code, filename, rep, engine if ai else None, provider)
        return {"kind": "frontend", "filename": filename, "code": code, "report": rep,
                "autofix": {"applied": applied, "patched_code": fixed if applied else None}, "ai": ai_report}
    if kind == "binary":
        return {"kind": "binary", "filename": filename, "report": BinaryREAScanner(engine).analyze(data, filename, ai=ai, provider=provider)}
    if kind == "zip":
        return {"kind": "zip", "filename": filename, "report": audit_zip(data, filename, engine, ai, provider)}
    if kind in ("requirements", "package_json"):
        return {"kind": kind, "filename": filename, "text": _decode(data)}
    if kind == "openapi":
        return {"kind": "openapi", "filename": filename, "text": _decode(data)}
    raise ValueError("unsupported file type. Accepted: .py .js .jsx .ts .tsx .html .pyc .exe .dll .so .elf .zip, requirements.txt, package.json, OpenAPI specs")


# --------------------------------------------------------------------------- batch engine (ZIP in memory, ZIP on disk, local folder)
def _safe_name(n: str) -> Optional[str]:
    n = n.replace("\\", "/")
    p = PurePosixPath(n)
    if p.is_absolute() or ".." in p.parts or re.match(r"^[A-Za-z]:", n):
        return None
    return str(p)


class _Batch:
    """Per-file analysis shared by every source (zip bytes / zip on disk / folder).  Holds all counters."""

    def __init__(self, source: str, archive: str, limits: dict):
        from backend.verifier.formal_verifier import FormalVerifier
        self.source, self.archive, self.limits = source, archive, limits
        self.t0 = time.time()
        self.deadline = self.t0 + limits["time_s"]
        self.files: list[dict] = []
        self.skipped: list[dict] = []
        self.skip_counts: dict[str, int] = {}
        self.patched: dict[str, str] = {}
        self.totals = {"python_files": 0, "frontend_files": 0, "binaries": 0, "dependency_files": 0, "api_specs": 0, "other": 0}
        self.sev = {s: 0 for s in SEV_ORDER}
        self.bytes_read, self.verified_n, self.audited = 0, 0, 0
        self.verify_start = time.time()
        self.truncated: Optional[str] = None
        self.verifier, self.rea = FormalVerifier(), BinaryREAScanner(None)
        self.dep_texts: dict[str, str] = {}
        self.spec_hits: list[dict] = []
        # cross-file context for the AI attack-chain report: call graph, route->handler map, config/env
        # exposures, and which files share the same raw-input taint sources (multi-file taint paths).
        self.call_graph_edges: list[str] = []
        self.routes: list[dict] = []
        self.config_env_exposures: list[dict] = []
        self.taint_source_usage: dict[str, list[str]] = {}

    # ---- bookkeeping
    def skip(self, shown: str, reason: str, count_key: Optional[str] = None) -> None:
        if count_key:
            self.skip_counts[count_key] = self.skip_counts.get(count_key, 0) + 1
        elif len(self.skipped) < 300:
            self.skipped.append({"file": shown, "reason": reason})

    def bump(self, sev: str, n: int = 1) -> None:
        if sev in self.sev:
            self.sev[sev] += n

    def budget_ok(self, size: int) -> bool:
        if time.time() > self.deadline:
            self.truncated = f"time budget of {int(self.limits['time_s'])} s reached"
            return False
        if self.bytes_read + size > self.limits["max_read"]:
            self.truncated = f"read budget of {self.limits['max_read'] // 1024 // 1024} MB reached"
            return False
        return True

    # ---- the per-file analysis
    def process(self, safe: str, shown: str, blob: bytes) -> None:
        self.bytes_read += len(blob)
        kind = classify(shown, blob)
        entry: dict[str, Any] = {"file": shown, "kind": kind, "size": len(blob), "findings": 0, "severity": {}, "status": "ok", "notes": ""}
        try:
            if kind == "python":
                self.totals["python_files"] += 1
                code = _decode(blob)
                try:
                    ast.parse(code)
                except SyntaxError as exc:
                    entry.update(status="syntax error", notes=f"line {exc.lineno}: {exc.msg}")
                    self.files.append(entry); return
                rep = _sast(code, shown)
                fl = rep["findings"]
                entry["findings"] = len(fl)
                self.call_graph_edges += extract_call_graph_edges(code, shown)
                self.routes += extract_routes(code, shown)
                self.config_env_exposures += extract_config_env_exposures(code, shown)
                tsu = extract_taint_source_usage(code, shown)
                if tsu:
                    self.taint_source_usage[shown] = tsu
                for f in fl:
                    sc = f.get("severity_score", 0)
                    sev = "CRITICAL" if sc >= 9 else "HIGH" if sc >= 7 else "MEDIUM" if sc >= 4 else "LOW"
                    entry["severity"][sev] = entry["severity"].get(sev, 0) + 1
                    self.bump(sev)
                entry["rules"] = sorted({f["rule_id"] for f in fl})
                if fl:
                    pr = RulePatcher().patch(code, shown)
                    after = SASTScanner().scan(source=pr.patched_code, filename=shown)
                    entry.update(after=len(after), fixes_applied=len(pr.applied), unresolved=len(pr.unresolved))
                    try:
                        ast.parse(pr.patched_code); ok_syntax = True
                    except SyntaxError:
                        ok_syntax = False
                    if pr.changed and ok_syntax and len(after) < len(fl):
                        self.patched[safe] = pr.patched_code
                        entry["verdict"] = "not verified (batch limit)"
                        if self.verified_n < VERIFY_MAX_FILES and len(blob) <= VERIFY_MAX_BYTES and time.time() - self.verify_start < VERIFY_BUDGET_S:
                            try:
                                cert = self.verifier.verify(code, pr.patched_code, shown)
                                entry["verdict"], entry["certificate_hash"] = cert.verdict, cert.certificate_hash
                                self.verified_n += 1
                            except Exception as exc:
                                entry["verdict"] = f"verifier error: {type(exc).__name__}"
                        entry["status"] = "patched"
                    else:
                        entry["status"] = "manual review"
                        entry["notes"] = "automatic patch could not safely resolve all findings"
            elif kind == "frontend":
                self.totals["frontend_files"] += 1
                code = _decode(blob)
                rep = scan_frontend(code, shown)
                entry["findings"], entry["severity"] = rep["summary"]["total"], rep["summary"]["by_severity"]
                for sv, n in rep["summary"]["by_severity"].items():
                    self.bump(sv, n)
                entry["rules"] = sorted(rep["summary"]["by_rule"])
                fixed, applied = autofix_frontend(code)
                if applied:
                    self.patched[safe] = fixed
                    entry["status"] = "patched (rel=noopener only)"
                elif entry["findings"]:
                    entry["status"] = "manual review"
            elif kind == "binary":
                self.totals["binaries"] += 1
                rep = self.rea.analyze(blob, shown, ai=False)
                entry["findings"] = len(rep["sinks"]) + len(rep["triage"]["flags"]) + len(rep["indicators"]["secrets"])
                entry["notes"] = f"risk {rep['risk']['score']}/100 {rep['risk']['verdict']}"
                entry["risk"] = rep["risk"]["score"]
                entry["status"] = "review" if rep["risk"]["score"] >= 40 else "ok"
                if rep["risk"]["score"] >= 70:
                    self.bump("HIGH")
                elif rep["risk"]["score"] >= 40:
                    self.bump("MEDIUM")
            elif kind in ("requirements", "package_json"):
                self.totals["dependency_files"] += 1
                self.dep_texts[kind] = self.dep_texts.get(kind, "") + ("\n" if kind in self.dep_texts else "") + _decode(blob)
                entry["notes"] = "queued for OSV + CISA KEV scan"
            elif kind == "openapi":
                self.totals["api_specs"] += 1
                self.spec_hits.append({"file": shown, "text": _decode(blob)})
            else:
                self.totals["other"] += 1
                return
        except Exception as exc:
            entry.update(status="error", notes=f"{type(exc).__name__}: {str(exc)[:120]}")
        self.audited += 1
        self.files.append(entry)

    # ---- dependency + spec roll-up and report
    def finish(self) -> dict[str, Any]:
        deps = None
        if self.dep_texts:
            try:
                from backend.tools import scan_dependencies
                r = scan_dependencies(self.dep_texts.get("requirements", ""), self.dep_texts.get("package_json", ""))
                deps = {"packages_scanned": r["packages_scanned"], "vulnerable_packages": r["vulnerable_packages"], "total_vulnerabilities": r["total_vulnerabilities"],
                        "severity_counts": r["severity_counts"], "actively_exploited": r.get("threat_radar", {}).get("actively_exploited", 0), "offline": r.get("offline", False),
                        "top": [{"package": f"{p['name']}=={p['version']}", "max_severity": p["max_severity"], "vulns": len(p["vulnerabilities"]), "fix": p.get("minimum_safe_version")}
                                for p in r["results"] if p["vulnerable"]][:15]}
                for sv, n in r["severity_counts"].items():
                    self.bump(sv, n)
            except Exception as exc:
                deps = {"error": f"{type(exc).__name__}: {str(exc)[:160]}"}
        specs = []
        if self.spec_hits:
            from backend.scanners.openapi_auditor import OpenAPIAuditor
            for sp in self.spec_hits[:5]:
                try:
                    a = OpenAPIAuditor().audit(sp["text"])
                    specs.append({"file": sp["file"], "score": a["score"], "grade": a["grade"], "score_after": a["hardening"]["score_after"], "findings": len(a["findings"])})
                except Exception as exc:
                    specs.append({"file": sp["file"], "error": str(exc)[:120]})
        return {"deps": deps, "specs": specs}


AI_ATTACK_CHAIN_SYSTEM = (
    "You are a principal application security architect producing a cross-file attack-chain report for a whole codebase that was just scanned. "
    "You are given a compact summary of the project structure, the most severe findings per file (Python SAST + Z3-verified fixes, frontend XSS/secret "
    "findings, binary/REA risk, dependency CVEs, OpenAPI issues), any matching real CISA Known Exploited Vulnerabilities, AND raw cross-file structural "
    "context extracted directly from the source: cross_file_call_graph_edges (function -> callee edges, 'file:function -> module.callee'), "
    "route_to_handler_map (exact Flask/FastAPI route -> handler-function mapping per file), config_env_exposures (exact env-var/config names read or "
    "hardcoded per file), and multi_file_taint_paths (raw-input sources like request.form/request.args read by more than one file - a concrete, "
    "evidence-based candidate for a cross-file taint path, not a guess). Ground every attack chain you describe in these EXACT names/routes/files when "
    "they are relevant - citing a real route path, handler function name, or config var name from the data makes the chain concrete instead of generic. "
    "Explain concretely HOW the "
    "flaws in different layers (frontend, API spec, backend code, dependencies, binaries) could be CHAINED together by a real attacker into one or more "
    "end-to-end attack paths (e.g. 'a stolen token from the frontend XSS finding in X is replayed against the unauthenticated endpoint in Y, whose SQL "
    "injection in Z yields full database access'). Only connect findings that are plausibly related given the data; do not invent files or vulnerabilities "
    "that are not listed. Reply with ONE JSON object with keys: narrative (string: 2-4 paragraph executive summary), "
    "attack_chains (array of short strings, each ONE concrete chained scenario across >=2 files/layers where possible), "
    "architectural_remediation (array of short imperative strings, prioritized), risk_level (low|medium|high|critical), confidence (low|medium|high)."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _offline_attack_chain(b: "_Batch", ds: dict) -> dict[str, Any]:
    by_kind: dict[str, list[dict]] = {}
    for f in b.files:
        if f.get("findings"):
            by_kind.setdefault(f["kind"], []).append(f)
    chains = []
    if by_kind.get("python") and by_kind.get("frontend"):
        chains.append("Frontend findings (e.g. token/secret exposure or XSS) combined with unresolved Python backend findings could let a client-side "
                      "compromise be escalated into a server-side one - review both together, not as separate issues.")
    if ds["deps"] and ds["deps"].get("actively_exploited"):
        chains.append(f"{ds['deps']['actively_exploited']} dependency CVE(s) are in the CISA KEV catalog (actively exploited in the wild) - "
                      "treat these as the highest-priority upgrade path regardless of other findings.")
    if by_kind.get("binary"):
        chains.append("Uploaded binaries were flagged by static triage; if any ship inside this project's build/deploy pipeline, "
                      "a compromised binary could undermine fixes made elsewhere in the source.")
    if ds["specs"] and any(s.get("score", 100) < 60 for s in ds["specs"]):
        chains.append("A weakly-secured OpenAPI surface (BOLA/broken-auth risk) combined with backend code findings could allow direct, "
                      "unauthenticated exploitation of the same flaws the SAST scan already flagged.")
    total_critical = b.sev.get("CRITICAL", 0) + b.sev.get("HIGH", 0)
    narrative = (f"Offline rule-based synthesis (no AI key configured): {len(b.files)} file(s) analysed, {total_critical} CRITICAL/HIGH finding(s) overall "
                "across {} kind(s) of asset ({}). This is a mechanical summary, not an AI-correlated attack-chain analysis - "
                "add a Gemini/Groq API key for a full cross-file narrative.".format(len(by_kind), ", ".join(sorted(by_kind)) or "none"))
    risk = "critical" if b.sev.get("CRITICAL") else "high" if b.sev.get("HIGH") else "medium" if any(b.sev.values()) else "low"
    remediation = ["Fix CRITICAL/HIGH Python findings first - they are Z3-verifiable.", "Rotate and relocate any secrets found in frontend or binary files.",
                  "Upgrade dependencies flagged in CISA KEV immediately."] if total_critical else ["No critical cross-file risk pattern detected by the offline engine."]
    dashboard = default_extended(dict(b.sev), [f.get("title", "") for f in b.files if f.get("findings")] + list(by_kind), 0)
    return {"ai_used": False, "narrative": narrative, "attack_chains": chains or ["Not enough correlated findings across layers for a chain (offline mode)."],
            "architectural_remediation": remediation, "risk_level": risk, "confidence": "low", "meta": {"provider": "offline", "model": "template"},
            "dashboard": dashboard}


def _ai_attack_chain_report(b: "_Batch", ds: dict, engine: Any, provider: str = "auto") -> dict[str, Any]:
    """One Gemini 3.5 Flash call (never per-file) correlating the batch's worst findings into attack chains."""
    top_files = sorted((f for f in b.files if f.get("findings")), key=lambda f: -(f.get("findings") or 0))[:25]
    terms = [f["kind"] for f in top_files] + sorted({r for f in top_files for r in (f.get("rules") or [])})[:10]
    if ds["deps"]:
        terms += [t["package"].split("==")[0] for t in ds["deps"].get("top", [])[:5]]
    kev = kev_matches_for(terms, limit=8)
    # multi-file taint paths: which raw-input taint sources are read by more than one file (a real candidate
    # for a cross-file taint path, since the same class of untrusted input reaches several places in the project)
    multi_file_taint: list[dict] = []
    source_to_files: dict[str, list[str]] = {}
    for f, sources in b.taint_source_usage.items():
        for s in sources:
            source_to_files.setdefault(s, []).append(f)
    for source, files in source_to_files.items():
        if len(files) > 1:
            multi_file_taint.append({"taint_source": source, "files": files[:10]})
    if engine is not None and provider != "offline" and (top_files or ds["deps"] or ds["specs"]):
        payload = {"project_totals": b.totals, "severity_totals": b.sev, "files": [{k: f[k] for k in ("file", "kind", "findings", "status") if k in f} |
                  {"rules": f.get("rules"), "risk": f.get("risk"), "verdict": f.get("verdict")} for f in top_files],
                  "dependencies": ds["deps"], "api_specs": ds["specs"],
                  "cross_file_call_graph_edges": b.call_graph_edges[:80], "route_to_handler_map": b.routes[:40],
                  "config_env_exposures": b.config_env_exposures[:30], "multi_file_taint_paths": multi_file_taint[:20]}
        prompt = json.dumps(payload, default=str)[:28000] + kev_prompt_block(kev)
        try:
            data, meta = engine.complete_json(AI_ATTACK_CHAIN_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("narrative"), str) and data["narrative"].strip():
            fallback_dash = default_extended(dict(b.sev), terms, len(kev))
            return {"ai_used": True, "narrative": data["narrative"], "attack_chains": [str(x) for x in data.get("attack_chains", [])][:20],
                    "architectural_remediation": [str(x) for x in data.get("architectural_remediation", [])][:20],
                    "risk_level": data.get("risk_level", "medium"), "confidence": data.get("confidence", "medium"), "meta": meta, "kev_matches": kev,
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    rep = _offline_attack_chain(b, ds)
    rep["kev_matches"] = kev
    return rep


def _build_report(b: _Batch, extra: dict, deps_specs: dict, include_unchanged: bool) -> dict[str, Any]:
    interesting = [f for f in b.files if f.get("findings") or f["status"] not in ("ok",)]
    listed = interesting[:2000] + [f for f in b.files if f not in interesting][:max(0, 300 - len(interesting))]
    return {"archive": b.archive, "source": b.source, "elapsed_s": round(time.time() - b.t0, 1), "totals": b.totals, "severity_totals": b.sev,
            "files_audited": b.audited, "files_with_findings": sum(1 for f in b.files if f.get("findings")), "files": listed,
            "files_truncated_in_listing": len(b.files) > len(listed), "skipped": b.skipped, "skip_counts": b.skip_counts,
            "bytes_scanned": b.bytes_read, "truncated": b.truncated, "dependencies": deps_specs["deps"], "api_specs": deps_specs["specs"],
            "patched_count": len(b.patched), "verified_count": sum(1 for f in b.files if f.get("verdict") == "VERIFIED"),
            "patched_only": not include_unchanged,
            "note": ("Batch mode patches with the deterministic offline rule engine (fast, no API quota) and verifies up to "
                     f"{VERIFY_MAX_FILES} patched files with Z3 + sandbox; open a single .py file in Tab 1 for LLM healing and a full certificate."
                     + ("" if include_unchanged else " The patched archive contains only the changed files plus CYBERGUARD_REPORT.json (project is large)."))
                    + " Heavy folders (node_modules, .git, venv, __pycache__) and media/binary assets were skipped without being read.", **extra}


def _write_output(target: Any, zf: Optional[zipfile.ZipFile], b: _Batch, report_core: dict, include_unchanged: bool) -> None:
    import shutil
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zo:
        if include_unchanged and zf is not None:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                safe = _safe_name(info.filename)
                if safe is None or stat.S_ISLNK(info.external_attr >> 16) or info.file_size > SA.size_cap(info.filename) * 8:
                    continue
                if safe in b.patched:
                    zo.writestr(safe, b.patched[safe].encode("utf-8"))
                else:
                    with zf.open(info) as src, zo.open(safe, "w", force_zip64=True) as dst:     # streamed member copy
                        shutil.copyfileobj(src, dst, 1024 * 1024)
        else:
            for safe, text in b.patched.items():
                zo.writestr(safe, text.encode("utf-8"))
        zo.writestr("CYBERGUARD_REPORT.json", json.dumps(report_core, indent=2, default=str))


def _audit_zipfile(zf: zipfile.ZipFile, filename: str, engine: Any, limits: dict, source: str, out: Any) -> tuple[dict, _Batch, bool]:
    infos = zf.infolist()
    if len(infos) > limits["max_entries"]:
        raise ValueError(f"archive has {len(infos)} entries (limit {limits['max_entries']})")
    declared = sum(i.file_size for i in infos)
    if limits["max_declared"] and declared > limits["max_declared"]:
        raise ValueError(f"archive expands to more than {limits['max_declared'] // 1024 // 1024} MB (zip-bomb guard)")
    for i in infos:
        if i.flag_bits & 0x1:
            raise ValueError("password-protected archives are not supported")
    names = [i.filename for i in infos if not i.is_dir()]
    top = {n.split("/", 1)[0] for n in names}
    prefix = (next(iter(top)) + "/") if len(top) == 1 and all("/" in n for n in names) else ""
    b = _Batch(source, filename, limits)
    for info in infos:
        if info.is_dir():
            continue
        safe = _safe_name(info.filename)
        shown = (safe[len(prefix):] if safe and safe.startswith(prefix) else safe) if safe else info.filename
        if safe is None:
            b.skip(info.filename, "unsafe path (zip-slip) - ignored"); continue
        if stat.S_ISLNK(info.external_attr >> 16):
            b.skip(shown, "symlink - ignored"); continue
        if any(part.lower() in SKIP_DIRS for part in PurePosixPath(safe).parts[:-1]):
            b.skip_counts["skipped_dirs"] = b.skip_counts.get("skipped_dirs", 0) + 1; continue
        if SA.is_media(safe):
            b.skip_counts["skipped_media"] = b.skip_counts.get("skipped_media", 0) + 1; continue
        if not SA.is_relevant(safe):
            b.skip_counts["skipped_other"] = b.skip_counts.get("skipped_other", 0) + 1; continue
        cap = SA.size_cap(safe)
        if info.file_size > cap:
            b.skip(shown, f"larger than {cap // 1024 // 1024} MB"); continue
        if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_RATIO and info.file_size > 1_000_000:
            b.skip(shown, "suspicious compression ratio"); continue
        if not b.budget_ok(info.file_size):
            break
        with zf.open(info) as fh:
            blob = fh.read(cap + 1)                # reads one member only - never the whole archive
        if len(blob) > cap:
            b.skip(shown, "member larger than declared size"); continue
        b.process(safe, shown, blob)
    include_unchanged = declared <= PATCHED_ONLY_ABOVE
    return {"entries": len(infos), "declared_bytes": declared}, b, include_unchanged


def audit_zip(data: bytes, filename: str = "project.zip", engine: Any = None, ai: bool = True, provider: str = "auto") -> dict[str, Any]:
    """Small archives held in memory (base64 API / MCP).  Same engine and guards as the disk-streamed variant."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"not a valid ZIP archive: {exc}") from exc
    extra, b, include_unchanged = _audit_zipfile(zf, filename, engine, LIMITS_SMALL, "zip", None)
    ds = b.finish()
    core = {"archive": filename, "generated_by": "CyberGuard AI", "patched_files": sorted(b.patched), "files": b.files, "dependencies": ds["deps"], "api_specs": ds["specs"]}
    out = io.BytesIO()
    _write_output(out, zf, b, core, True)
    rep = _build_report(b, extra, ds, True)
    rep["entries"] = extra["entries"]
    rep["ai_attack_chain"] = _ai_attack_chain_report(b, ds, engine if ai else None, provider)
    rep["patched_zip_b64"] = base64.b64encode(out.getvalue()).decode("ascii")
    rep["patched_zip_name"] = re.sub(r"\.zip$", "", filename, flags=re.I) + "_cyberguard_patched.zip"
    return rep


def audit_zip_path(path: str | Path, filename: str = "project.zip", engine: Any = None, ai: bool = True, provider: str = "auto") -> dict[str, Any]:
    """Archive already on disk (e.g. a 1 GB upload streamed to a temp file): members are read one by one, output is written to disk."""
    try:
        zf = zipfile.ZipFile(str(path))
    except zipfile.BadZipFile as exc:
        raise ValueError(f"not a valid ZIP archive: {exc}") from exc
    with zf:
        extra, b, include_unchanged = _audit_zipfile(zf, filename, engine, LIMITS_LARGE, "zip-on-disk", None)
        ds = b.finish()
        core = {"archive": filename, "generated_by": "CyberGuard AI", "patched_files": sorted(b.patched), "files": b.files[:2000], "dependencies": ds["deps"], "api_specs": ds["specs"],
                "skip_counts": b.skip_counts}
        rid, outp = SA.new_result_file(".zip")
        _write_output(outp, zf, b, core, include_unchanged)
    rep = _build_report(b, extra, ds, include_unchanged)
    rep["ai_attack_chain"] = _ai_attack_chain_report(b, ds, engine if ai else None, provider)
    rep.update(entries=extra["entries"], patched_zip_id=rid, patched_zip_path=str(outp), patched_zip_size=outp.stat().st_size,
               patched_zip_name=re.sub(r"\.zip$", "", filename, flags=re.I) + "_cyberguard_patched.zip")
    return rep


def audit_folder(path: str, engine: Any = None, ai: bool = True, provider: str = "auto") -> dict[str, Any]:
    """Audit a local project folder in place - nothing is uploaded or copied; originals are never modified."""
    root = SA.check_local_folder(path)
    b = _Batch("local-folder", str(root), LIMITS_LARGE)
    stats: dict = {}
    n = 0
    for safe, full, size in SA.iter_folder_entries(root, stats, b.deadline):
        n += 1
        cap = SA.size_cap(safe)
        if size > cap:
            b.skip(safe, f"larger than {cap // 1024 // 1024} MB"); continue
        if n > b.limits["max_entries"]:
            b.truncated = f"entry limit of {b.limits['max_entries']} files reached"; break
        if not b.budget_ok(size):
            break
        try:
            with open(full, "rb") as fh:
                blob = fh.read(cap + 1)
        except OSError as exc:
            b.skip(safe, f"unreadable: {type(exc).__name__}"); continue
        b.process(safe, safe, blob)
    if stats.get("truncated") and not b.truncated:
        b.truncated = stats["truncated"]
    for k in ("skipped_dirs", "skipped_media", "skipped_other", "skipped_links"):
        if stats.get(k):
            b.skip_counts[k] = b.skip_counts.get(k, 0) + stats[k]
    ds = b.finish()
    core = {"archive": str(root), "generated_by": "CyberGuard AI", "patched_files": sorted(b.patched), "files": b.files[:2000], "dependencies": ds["deps"], "api_specs": ds["specs"],
            "skip_counts": b.skip_counts}
    rid, outp = SA.new_result_file(".zip")
    _write_output(outp, None, b, core, False)
    rep = _build_report(b, {"entries": stats.get("seen", 0), "folder": str(root)}, ds, False)
    rep["ai_attack_chain"] = _ai_attack_chain_report(b, ds, engine if ai else None, provider)
    rep.update(patched_zip_id=rid, patched_zip_path=str(outp), patched_zip_size=outp.stat().st_size, patched_zip_name=root.name + "_cyberguard_patched.zip",
               note=rep["note"] + " Your original files were not modified.")
    return rep


def analyze_path(path: str | Path, filename: str, engine: Any = None, ai: bool = True, provider: str = "auto") -> dict[str, Any]:
    """Analyse a file that was streamed to disk.  ZIPs are never loaded whole; single files must fit their analyzer cap."""
    p = Path(path)
    with open(p, "rb") as fh:
        head = fh.read(8)
    size = p.stat().st_size
    if head[:4] == b"PK\x03\x04" or filename.lower().endswith(".zip"):
        return {"kind": "zip", "filename": filename, "report": audit_zip_path(p, filename, engine, ai, provider)}
    cap = SA.size_cap(filename)
    if size > cap:
        raise ValueError(f"{filename}: single files up to {cap // 1024 // 1024} MB are analysed directly "
                         f"({size // 1024 // 1024} MB given). Put large projects in a .zip (up to 1 GB) or use 'Scan Local Folder Path'.")
    return analyze_upload(filename, p.read_bytes(), engine, ai, provider)
