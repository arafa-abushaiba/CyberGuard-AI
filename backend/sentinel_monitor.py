"""
Live Sentinel & Continuous Monitor - the 8th CyberGuard AI scanner backend.

Registers website / local-hosting-folder targets on a persisted watchlist (``data/sentinel_watchlist.json``),
and for each target on every sweep (manual "check now", the optional background loop, or a fresh CISA KEV
sync):

* **Website targets** get an HTTP heartbeat probe - status, latency, TLS/security-header drift, a DOM
  content-hash (defacement signal), redirect-target drift, and a tech-stack fingerprint - reusing the exact
  same passive, SSRF-protected primitives as the Live Website Auditor (``backend.scanners.web_auditor``).
* **Folder targets** get File Integrity Monitoring (FIM): every relevant file is SHA-256 hashed and diffed
  against the previous sweep's baseline, flagging created/modified/deleted files, dependency-manifest drift,
  and new files matching common web-shell/backdoor content signatures.
* Every target's detected tech stack (website) or dependency manifest (folder) is cross-referenced against
  the live CISA KEV catalog (``backend.rag.threat_intel``); a CVE that newly appears raises a
  ``NEW_CISA_KEV_EXPOSURE`` alert.
* Pasted/uploaded access-log slices (or the 1-click synthetic demo burst, ``generate_demo_attack_log``) are
  scanned for brute-force logins, path-traversal/.env probing, SQLi/XSS payloads and abnormal per-IP request
  spikes.

Whenever anomalies or a new KEV match fire, the raw telemetry is handed to the same deterministic,
bilingual AI-dashboard pipeline every other scanner uses (``backend.ai_common``): a full AI Incident Alert
is produced with a risk_score/posture_scores clamped to an objective baseline, an attack-chain, an attacker
persona, novel findings and English/Arabic prose - then persisted (``data/sentinel_alerts.json``) and
optionally dispatched to a Slack/Discord-style webhook, Telegram and/or SMTP email (all off unless
configured in ``.env``; failures here are always swallowed - a notification channel must never break a
sweep).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import smtplib
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Optional

import requests

from backend.ai_common import (
    BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields,
    parse_extended, severity_counts_from,
)
from backend.rag.enrich import kev_matches_for, kev_prompt_block
from backend.rag.threat_intel import get_threat_intel
from backend.scanners.stream_audit import SKIP_DIRS, check_local_folder, is_media
from backend.scanners.web_auditor import AuditError, analyze_headers, fingerprint, header_score
from backend.scanners.web_auditor import _get as _wa_get  # noqa: F401  (module-internal reuse, same codebase)
from backend.scanners.web_auditor import _validate as _wa_validate  # noqa: F401

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
WATCHLIST_FILE = DATA_DIR / "sentinel_watchlist.json"
ALERTS_FILE = DATA_DIR / "sentinel_alerts.json"
MAX_ALERTS = 300
MAX_FIM_FILES = 20000
MAX_FIM_FILE_BYTES = 10 * 1024 * 1024

_LOCK = threading.RLock()


class SentinelError(ValueError):
    pass


# --------------------------------------------------------------------------- persistence (JSON, atomic writes)
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _save_json_atomic(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    os.replace(tmp, path)


def load_watchlist() -> list[dict]:
    with _LOCK:
        return _load_json(WATCHLIST_FILE, [])


def save_watchlist(items: list[dict]) -> None:
    with _LOCK:
        _save_json_atomic(WATCHLIST_FILE, items)


def load_alerts() -> list[dict]:
    with _LOCK:
        return _load_json(ALERTS_FILE, [])


def save_alerts(items: list[dict]) -> None:
    with _LOCK:
        _save_json_atomic(ALERTS_FILE, items[:MAX_ALERTS])


# --------------------------------------------------------------------------- watchlist CRUD
def list_targets() -> list[dict]:
    return load_watchlist()


def get_target(target_id: str) -> Optional[dict]:
    return next((t for t in load_watchlist() if t["id"] == target_id), None)


def add_target(kind: str, value: str, label: Optional[str] = None, interval_seconds: int = 300) -> dict:
    kind = (kind or "").strip().lower()
    if kind not in ("website", "folder"):
        raise SentinelError("kind must be 'website' or 'folder'")
    value = (value or "").strip()
    if not value:
        raise SentinelError("value is required")
    if kind == "website":
        try:
            value = _wa_validate(value)
        except AuditError as exc:
            raise SentinelError(str(exc)) from exc
    else:
        try:
            value = str(check_local_folder(value))
        except ValueError as exc:
            raise SentinelError(str(exc)) from exc
    items = load_watchlist()
    if any(t["kind"] == kind and t["value"] == value for t in items):
        raise SentinelError("this target is already on the watchlist")
    target = {
        "id": uuid.uuid4().hex[:12], "kind": kind, "value": value, "label": (label or value).strip()[:160],
        "interval_seconds": max(30, int(interval_seconds or 300)), "enabled": True,
        "created_at": _now_iso(), "last_checked": None, "last_status": None,
        "baseline": {}, "matched_kev_cves": [],
    }
    items.append(target)
    save_watchlist(items)
    return target


def remove_target(target_id: str) -> bool:
    items = load_watchlist()
    kept = [t for t in items if t["id"] != target_id]
    if len(kept) == len(items):
        return False
    save_watchlist(kept)
    return True


def _update_target(target_id: str, **patch: Any) -> None:
    items = load_watchlist()
    for t in items:
        if t["id"] == target_id:
            t.update(patch)
            break
    save_watchlist(items)


# --------------------------------------------------------------------------- website heartbeat
def check_site(target: dict) -> dict[str, Any]:
    """Heartbeat probe: HTTP status/latency, TLS/security-header drift, a content-hash (defacement
    signal), suspicious-redirect detection and tech-stack-fingerprint drift - reusing the same
    SSRF-protected fetch/analysis primitives as the Live Website Auditor."""
    url = target["value"]
    baseline = target.get("baseline") or {}
    t0 = time.time()
    try:
        r, body, chain = _wa_get(url)
    except AuditError as exc:
        return {"observed": {"reachable": False, "error": str(exc)},
                "anomalies": [{"type": "SITE_UNREACHABLE", "severity": "HIGH", "detail": f"target unreachable: {exc}"}]}
    elapsed = round(time.time() - t0, 3)
    final = chain[-1]
    headers = dict(r.headers)
    from urllib.parse import urlparse
    https = urlparse(final).scheme == "https"
    text = body.decode("utf-8", "replace")
    content_hash = hashlib.sha256(body).hexdigest()
    header_items = analyze_headers(headers, https, [])
    score, grade = header_score(header_items)
    tech = fingerprint(text, headers)
    tech_names = sorted({t["technology"] for t in tech})
    title_m = re.search(r"<title[^>]*>([^<]{1,120})", text, re.I)
    observed = {
        "reachable": True, "status": r.status_code, "final_url": final, "elapsed_s": elapsed,
        "content_hash": content_hash, "header_score": score, "header_grade": grade,
        "technologies": tech_names, "server_header": headers.get("Server", ""),
        "title": title_m.group(1).strip() if title_m else None,
    }
    anomalies: list[dict] = []
    if baseline:
        if baseline.get("status") and r.status_code >= 400 and baseline["status"] != r.status_code:
            anomalies.append({"type": "STATUS_DROP", "severity": "HIGH",
                              "detail": f"HTTP status changed {baseline['status']} -> {r.status_code}"})
        if baseline.get("final_url") and baseline["final_url"] != final:
            anomalies.append({"type": "SUSPICIOUS_REDIRECT", "severity": "MEDIUM",
                              "detail": f"final destination changed from {baseline['final_url']} to {final}"})
        bl_elapsed = baseline.get("elapsed_s")
        if bl_elapsed and elapsed > max(bl_elapsed * 4, bl_elapsed + 3):
            anomalies.append({"type": "LATENCY_SPIKE", "severity": "LOW",
                              "detail": f"response latency jumped from {bl_elapsed}s to {elapsed}s"})
        if baseline.get("content_hash") and baseline["content_hash"] != content_hash:
            anomalies.append({"type": "CONTENT_CHANGED", "severity": "LOW",
                              "detail": "page content hash changed since the last check (legitimate update or possible defacement)"})
        bl_score = baseline.get("header_score")
        if bl_score is not None and score < bl_score - 10:
            anomalies.append({"type": "HEADER_DRIFT", "severity": "MEDIUM",
                              "detail": f"security header score dropped from {bl_score} to {score} (grade {grade}) - headers may have been stripped"})
        removed_tech = sorted(set(baseline.get("technologies", [])) - set(tech_names))
        added_tech = sorted(set(tech_names) - set(baseline.get("technologies", [])))
        if removed_tech or added_tech:
            anomalies.append({"type": "TECH_STACK_DRIFT", "severity": "LOW",
                              "detail": f"detected technology stack changed - added: {added_tech or 'none'}, removed: {removed_tech or 'none'}"})
    return {"observed": observed, "anomalies": anomalies}


# --------------------------------------------------------------------------- folder FIM
_FIM_SUSPICIOUS_PATTERNS = [re.compile(p, re.I) for p in (
    r"eval\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress)",
    r"(?:system|exec|passthru|shell_exec|popen)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
    r"<\?php\s+@?(?:eval|assert|system|exec|shell_exec|passthru)\s*\(",
    r"child_process[\'\"]?\)?\s*\.\s*exec(?:Sync)?\s*\(",
    r"base64_decode\s*\(\s*['\"][A-Za-z0-9+/=]{80,}",
    r"os\.system\s*\(\s*request\.(?:args|form|values|GET|POST)",
)]
_FIM_SUSPICIOUS_EXT = {".php", ".phtml", ".php3", ".php4", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".phar"}
_FIM_SNIFF_EXT = _FIM_SUSPICIOUS_EXT | {".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".htm"}


def _hash_file(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _iter_all_files(root: Path, max_files: int = MAX_FIM_FILES):
    """Walk every file under `root` (skipping heavy/irrelevant dirs and media, but - unlike the generic
    project auditor - NOT filtering by file extension) so an unexpected file type (e.g. a .php web shell
    dropped into a Python/JS project) is still hashed and diffed."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d.lower() not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))]
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            if os.path.islink(full) or is_media(fn):
                continue
            n += 1
            if n > max_files:
                return
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            yield rel, full


def check_folder(target: dict) -> dict[str, Any]:
    """File Integrity Monitoring sweep: SHA-256 every relevant file and diff against the previous
    baseline, flagging created/modified/deleted files, dependency-manifest drift, and new files that
    match a common web-shell/backdoor content signature or carry a suspicious extension for this
    project. The first-ever sweep of a target only establishes the baseline (nothing to diff against yet)."""
    root = Path(target["value"])
    if not root.is_dir():
        return {"observed": {"reachable": False}, "anomalies": [
            {"type": "FOLDER_MISSING", "severity": "HIGH", "detail": f"watched folder no longer exists: {root}"}]}
    baseline_files: dict[str, dict] = (target.get("baseline") or {}).get("files", {})
    current: dict[str, dict] = {}
    for rel, full in _iter_all_files(root):
        try:
            size = os.path.getsize(full)
        except OSError:
            continue
        if size > MAX_FIM_FILE_BYTES:
            continue
        digest = _hash_file(full)
        if digest is None:
            continue
        current[rel] = {"sha256": digest, "size": size}
    anomalies: list[dict] = []
    if baseline_files:
        created = sorted(set(current) - set(baseline_files))
        deleted = sorted(set(baseline_files) - set(current))
        modified = sorted(r for r in (set(current) & set(baseline_files)) if current[r]["sha256"] != baseline_files[r]["sha256"])
        for rel in created:
            ext = Path(rel).suffix.lower()
            content_flag = False
            if ext in _FIM_SNIFF_EXT:
                full = root / rel
                try:
                    if full.stat().st_size < 2_000_000:
                        txt = full.read_text(encoding="utf-8", errors="ignore")
                        content_flag = any(p.search(txt) for p in _FIM_SUSPICIOUS_PATTERNS)
                except OSError:
                    pass
            suspicious_ext = ext in _FIM_SUSPICIOUS_EXT
            sev = "CRITICAL" if (suspicious_ext or content_flag) else "MEDIUM"
            detail = f"new file created: {rel}"
            if content_flag:
                detail += " (content matches a known web-shell/backdoor pattern)"
            if suspicious_ext:
                detail += f" (unexpected '{ext}' extension for this project)"
            anomalies.append({"type": "FIM_FILE_CREATED", "severity": sev, "detail": detail, "path": rel})
        for rel in modified:
            name = Path(rel).name.lower()
            is_dep = name in ("package.json", "package-lock.json", "yarn.lock") or bool(re.fullmatch(r"requirements[\w.\-]*\.txt", name))
            anomalies.append({
                "type": "FIM_DEPENDENCY_DRIFT" if is_dep else "FIM_FILE_MODIFIED",
                "severity": "HIGH" if is_dep else "MEDIUM",
                "detail": f"{'dependency manifest' if is_dep else 'file'} modified: {rel}", "path": rel,
            })
        for rel in deleted:
            anomalies.append({"type": "FIM_FILE_DELETED", "severity": "MEDIUM", "detail": f"file deleted: {rel}", "path": rel})
    observed = {"reachable": True, "file_count": len(current), "files": current}
    return {"observed": observed, "anomalies": anomalies}


# --------------------------------------------------------------------------- CISA KEV auto-matcher
def kev_matches_for_target(target: dict, check_result: dict) -> list[dict]:
    """Cross-reference this target's tech stack (website) or dependency manifests (folder) against the
    live CISA KEV catalog. Website targets have only a detected technology NAME to go on, so - exactly
    like the Live Website Auditor - this is a fuzzy relevance search (`kev_matches_for`). Folder targets
    have real package names AND versions, so this instead resolves exact CVE ids via a real OSV.dev
    lookup (`OSVScanner.scan_manifests`) and an exact CVE-id KEV lookup (`ThreatIntel.radar`) - far more
    precise than name-fuzzing, and the same machinery the Dependencies & CISA KEV Radar tab uses."""
    observed = check_result.get("observed", {})
    if target["kind"] == "website":
        terms = list(observed.get("technologies", []) or [])
        return kev_matches_for(terms, limit=8) if terms else []
    root = Path(target["value"])
    req_path, pkg_path = root / "requirements.txt", root / "package.json"
    req_text = req_path.read_text(encoding="utf-8", errors="ignore") if req_path.is_file() else None
    pkg_text = pkg_path.read_text(encoding="utf-8", errors="ignore") if pkg_path.is_file() else None
    if not (req_text or pkg_text):
        return []
    try:
        from backend.scanners.osv_scanner import OSVScanner
        osv_report = OSVScanner().scan_manifests(req_text, pkg_text)
        return (get_threat_intel().radar(osv_report).get("matches") or [])[:8]
    except Exception:
        return []


# --------------------------------------------------------------------------- suspicious log / attack-burst analyzer
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_FAILED_LOGIN_RE = re.compile(r"(?:failed login|invalid password|authentication failure|401 unauthoriz|login failed|incorrect password)", re.I)
_PATH_TRAVERSAL_RE = re.compile(r"(?:\.\./|\.\.%2f|/etc/passwd|/\.env\b|/\.git/|/\.ssh/|boot\.ini|win\.ini)", re.I)
_SQLI_RE = re.compile(r"(?:'|%27)\s*(?:or|and)\s*(?:'|%27)?\s*\d*\s*=|union(?:\s|%20)+select|sleep\(\d|benchmark\(|information_schema|--\s", re.I)
_XSS_RE = re.compile(r"<script|%3cscript|onerror\s*=|onload\s*=|javascript:", re.I)


def analyze_log_text(text: str, max_lines: int = 20000) -> dict[str, Any]:
    """Heuristic anomaly scan of a raw access/server log slice: brute-force logins (repeated
    failed-login indicators from one IP), path-traversal/.env/.git probing, SQLi/XSS payloads in the
    request line, and an IP that dominates the traffic in this slice (possible scan/DoS/bot)."""
    lines = (text or "").splitlines()[:max_lines]
    ip_counts: Counter = Counter()
    ip_failed_logins: Counter = Counter()
    traversal_hits, sqli_hits, xss_hits = [], [], []
    for line in lines:
        ipm = _IP_RE.search(line)
        ip = ipm.group(0) if ipm else None
        if ip:
            ip_counts[ip] += 1
        if _FAILED_LOGIN_RE.search(line) and ip:
            ip_failed_logins[ip] += 1
        if _PATH_TRAVERSAL_RE.search(line):
            traversal_hits.append(line[:300])
        if _SQLI_RE.search(line):
            sqli_hits.append(line[:300])
        if _XSS_RE.search(line):
            xss_hits.append(line[:300])
    anomalies: list[dict] = []
    for ip, n in ip_failed_logins.items():
        if n >= 5:
            anomalies.append({"type": "BRUTE_FORCE_LOGIN", "severity": "HIGH" if n >= 15 else "MEDIUM", "ip": ip, "count": n,
                              "detail": f"{n} failed-login indicator(s) from {ip} in this log slice"})
    if traversal_hits:
        anomalies.append({"type": "PATH_TRAVERSAL_PROBE", "severity": "HIGH", "count": len(traversal_hits),
                          "detail": f"{len(traversal_hits)} path-traversal / sensitive-file probe request(s) detected",
                          "samples": traversal_hits[:5]})
    if sqli_hits:
        anomalies.append({"type": "SQLI_PAYLOAD", "severity": "CRITICAL", "count": len(sqli_hits),
                          "detail": f"{len(sqli_hits)} request(s) contain a likely SQL-injection payload", "samples": sqli_hits[:5]})
    if xss_hits:
        anomalies.append({"type": "XSS_PAYLOAD", "severity": "HIGH", "count": len(xss_hits),
                          "detail": f"{len(xss_hits)} request(s) contain a likely XSS payload", "samples": xss_hits[:5]})
    total = sum(ip_counts.values()) or 1
    if ip_counts:
        top_ip, top_n = ip_counts.most_common(1)[0]
        if len(lines) >= 20 and top_n >= 20 and (top_n / total) > 0.4:
            anomalies.append({"type": "IP_REQUEST_SPIKE", "severity": "MEDIUM", "ip": top_ip, "count": top_n,
                              "detail": f"{top_ip} accounts for {top_n}/{total} ({top_n * 100 // total}%) of requests in this slice - possible scan/DoS/bot"})
    return {"lines_analyzed": len(lines), "unique_ips": len(ip_counts), "anomalies": anomalies, "top_ips": ip_counts.most_common(10)}


def generate_demo_attack_log() -> str:
    """Synthetic (clearly-labelled) access-log burst for the 1-click '🧪 Simulate Suspicious Attack
    Burst' demo button - deliberately trips brute-force, path-traversal, SQLi, XSS AND IP-spike
    detection at once, for live academic presentations without needing a real attacker."""
    atk_ip, benign_ip = "203.0.113.77", "198.51.100.23"
    lines = [f'{atk_ip} - - [02/Dec/2026:14:00:0{i} +0000] "POST /wp-login.php HTTP/1.1" 401 "-" "Failed login - invalid password for user admin"'
             for i in range(12)]
    lines += [
        f'{atk_ip} - - [02/Dec/2026:14:10:01 +0000] "GET /../../../../etc/passwd HTTP/1.1" 404 "-" "-"',
        f'{atk_ip} - - [02/Dec/2026:14:10:02 +0000] "GET /.env HTTP/1.1" 404 "-" "-"',
        f'{atk_ip} - - [02/Dec/2026:14:10:03 +0000] "GET /.git/config HTTP/1.1" 404 "-" "-"',
        f"{atk_ip} - - [02/Dec/2026:14:10:05 +0000] \"GET /search?q=1' OR '1'='1 HTTP/1.1\" 200 \"-\" \"-\"",
        f'{atk_ip} - - [02/Dec/2026:14:10:06 +0000] "GET /items?id=1 UNION SELECT username,password FROM users-- HTTP/1.1" 200 "-" "-"',
        f'{atk_ip} - - [02/Dec/2026:14:10:08 +0000] "GET /comment?x=<script>alert(1)</script> HTTP/1.1" 200 "-" "-"',
    ]
    lines += [f'{atk_ip} - - [02/Dec/2026:14:1{i % 9}:{i % 60:02d} +0000] "GET /product?id={i} HTTP/1.1" 200 "-" "-"' for i in range(40)]
    lines.append(f'{benign_ip} - - [02/Dec/2026:14:00:00 +0000] "GET / HTTP/1.1" 200 "-" "Mozilla/5.0"')
    return "\n".join(lines)


# --------------------------------------------------------------------------- AI incident report (deterministic + bilingual)
AI_SENTINEL_SYSTEM = (
    "You are a SOC analyst reviewing a REAL-TIME security incident just raised by an automated continuous-monitoring "
    "sentinel watching a specific live website or hosting folder. You are given: the trigger type that fired this alert, "
    "the monitored target's identity, and the raw anomaly telemetry - which may be HTTP heartbeat drift (status/latency/"
    "header/content-hash/tech-stack changes), File Integrity Monitoring diffs (exact file paths created/modified/deleted, "
    "noting any web-shell/backdoor content-pattern match), access-log anomalies (exact source IPs, request lines, payload "
    "samples), and/or live CISA KEV catalog matches (exact CVE ids) for this target's detected tech stack or dependencies. "
    "Read the raw telemetry yourself and reason about what is concretely happening right now and how an attacker would "
    "chain it, citing the EXACT evidence given (file paths, IPs, header names, CVE ids, request samples) - never generic "
    "advice. Reply with ONE JSON object with keys: summary (string: a specific, incident-tailored diagnosis of what is "
    "happening and why it matters right now), business_logic_risks (array of short strings, each tied to a concrete piece "
    "of evidence given), priority_fixes (array of short imperative strings, ordered by what to contain/remediate first for "
    "THIS incident), confidence (low|medium|high). Never invent a file, IP, header or CVE that is not in the data given."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _critical_exposures_in(anomalies: list[dict]) -> int:
    """Count anomalies that are themselves a confirmed critical exposure (a planted web-shell/backdoor,
    a live SQLi/XSS payload actually observed, or a ransomware-linked KEV match) - passed as an explicit
    `critical_exposures_count` into the shared deterministic scorer so a single such finding is not
    diluted by the generic per-severity weighting (SEVERITY_WEIGHT alone would treat it like any other
    CRITICAL-labelled finding; this is additive on top of that, not a replacement for it)."""
    flagged_types = {"SQLI_PAYLOAD", "NEW_CISA_KEV_EXPOSURE"}
    n = 0
    for a in anomalies:
        if a.get("type") in flagged_types and a.get("severity") == "CRITICAL":
            n += 1
        elif a.get("type") == "FIM_FILE_CREATED" and "backdoor" in str(a.get("detail", "")).lower():
            n += 1
    return n


def _offline_incident_report(trigger_type: str, target: Optional[dict], anomalies: list[dict], kev_matches: list[dict]) -> dict[str, Any]:
    sev_counts = severity_counts_from(anomalies)
    texts = [a.get("detail", "") for a in anomalies] + [trigger_type]
    top = sorted(anomalies, key=lambda a: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(a.get("severity"), 4))[:6]
    label = (target or {}).get("label") or (target or {}).get("value") or "unknown target"
    summary = (f"Offline rule-based synthesis (no AI key configured): {trigger_type} on '{label}'. "
              f"{len(anomalies)} anomaly signal(s) detected. " + ("Top: " + "; ".join(a.get("detail", "") for a in top) + "." if top else ""))
    fixes = [a["detail"] for a in top if a.get("severity") in ("CRITICAL", "HIGH")]
    if kev_matches:
        fixes.append(f"{len(kev_matches)} related CVE(s) are in the CISA KEV catalog (actively exploited): "
                     + ", ".join(m["cve_id"] for m in kev_matches[:5]))
    dashboard = default_extended(sev_counts, texts, len(kev_matches), critical_exposures_count=_critical_exposures_in(anomalies))
    return {"ai_used": False, "summary": summary,
            "business_logic_risks": [a.get("detail", "") for a in anomalies][:20] or ["No anomaly detail available."],
            "priority_fixes": fixes or ["No actionable anomalies."], "confidence": "low",
            "meta": {"provider": "offline", "model": "template"}, "kev_matches": kev_matches, "dashboard": dashboard}


def build_incident_report(trigger_type: str, target: Optional[dict], anomalies: list[dict], kev_matches: list[dict],
                          engine: Any = None, provider: str = "auto") -> dict[str, Any]:
    """Build the unified AI Incident Alert for a sentinel trigger - same deterministic-scoring +
    bilingual-dashboard shape (`dashboard.risk_score`/`posture_scores`/`attack_chain_*`/`novel_findings`
    + `_ar` siblings) every other CyberGuard AI scanner produces, so the Alert Center can render it
    through the exact same `render_ai_dashboard` component."""
    if engine is not None and provider != "offline":
        payload = {"trigger_type": trigger_type,
                  "target": {"kind": (target or {}).get("kind"), "value": (target or {}).get("value"), "label": (target or {}).get("label")},
                  "anomalies": anomalies[:30]}
        prompt = json.dumps(payload, default=str)[:28000] + kev_prompt_block(kev_matches)
        try:
            data, meta = engine.complete_json(AI_SENTINEL_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("summary"), str) and data["summary"].strip():
            sev_counts = severity_counts_from(anomalies)
            texts = [a.get("detail", "") for a in anomalies] + [trigger_type]
            fallback_dash = default_extended(sev_counts, texts, len(kev_matches), critical_exposures_count=_critical_exposures_in(anomalies))
            return {"ai_used": True, "summary": data["summary"],
                    "business_logic_risks": [str(x) for x in data.get("business_logic_risks", [])][:20],
                    "priority_fixes": [str(x) for x in data.get("priority_fixes", [])][:20],
                    "confidence": data.get("confidence", "medium"), "meta": meta, "kev_matches": kev_matches,
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    return _offline_incident_report(trigger_type, target, anomalies, kev_matches)


# --------------------------------------------------------------------------- alert store + multi-channel dispatch
def _severity_from_report(report: dict) -> str:
    risk = ((report or {}).get("dashboard") or {}).get("risk_score", 0)
    return "CRITICAL" if risk >= 80 else "HIGH" if risk >= 55 else "MEDIUM" if risk >= 30 else "LOW"


_SEV_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}


def worst_anomaly_severity(anomalies: list[dict]) -> Optional[str]:
    """The alert's severity badge should reflect the single worst thing actually found (so one
    confirmed web-shell drop among otherwise-quiet telemetry still reads CRITICAL), separate from the
    holistic deterministic `dashboard.risk_score` (which stays the same platform-wide 0-100 aggregate
    every scanner computes, for the executive gauge/radar)."""
    if not anomalies:
        return None
    return max((a.get("severity") for a in anomalies if a.get("severity") in _SEV_RANK), key=lambda s: _SEV_RANK[s], default=None)


def _dispatch_webhook(alert: dict) -> None:
    url = os.getenv("SENTINEL_WEBHOOK_URL", "").strip()
    if not url:
        return
    msg = (f"\U0001F6E1️ CyberGuard Sentinel Alert [{alert['severity']}] {alert['trigger_type']}\n"
          f"Target: {alert.get('target_label') or '(none)'}\n{(alert.get('report') or {}).get('summary', '')[:500]}")
    try:
        requests.post(url, json={"text": msg, "content": msg}, timeout=8)
    except requests.RequestException:
        pass


def _dispatch_telegram(alert: dict) -> None:
    token = os.getenv("SENTINEL_TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("SENTINEL_TELEGRAM_CHAT_ID", "").strip()
    if not (token and chat_id):
        return
    msg = (f"CyberGuard Sentinel Alert [{alert['severity']}] {alert['trigger_type']} - "
          f"{alert.get('target_label') or '(none)'}\n{(alert.get('report') or {}).get('summary', '')[:500]}")
    try:
        requests.post(f"https://api.telegram.org/bot{token}/sendMessage", json={"chat_id": chat_id, "text": msg[:4000]}, timeout=8)
    except requests.RequestException:
        pass


def _dispatch_email(alert: dict) -> None:
    host = os.getenv("SENTINEL_SMTP_HOST", "").strip()
    to = os.getenv("SENTINEL_SMTP_TO", "").strip()
    if not (host and to):
        return
    port = int(os.getenv("SENTINEL_SMTP_PORT", "587") or 587)
    user, password = os.getenv("SENTINEL_SMTP_USER", ""), os.getenv("SENTINEL_SMTP_PASSWORD", "")
    sender = os.getenv("SENTINEL_SMTP_FROM", user or "cyberguard-sentinel@localhost")
    recipients = [x.strip() for x in to.split(",") if x.strip()]
    msg = MIMEText(json.dumps(alert, indent=2, default=str)[:20000])
    msg["Subject"] = f"[CyberGuard Sentinel] {alert['severity']} - {alert['trigger_type']} - {alert.get('target_label') or ''}"
    msg["From"], msg["To"] = sender, to
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10) as s:
                if user:
                    s.login(user, password)
                s.sendmail(sender, recipients, msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=10) as s:
                s.starttls()
                if user:
                    s.login(user, password)
                s.sendmail(sender, recipients, msg.as_string())
    except Exception:
        pass    # a misconfigured/unreachable mail server must never break a sweep


def dispatch_alert(alert: dict) -> None:
    """Best-effort multi-channel dispatch (webhook + Telegram + SMTP email), each independently
    opt-in via `.env` and each wrapped so a failure never propagates."""
    _dispatch_webhook(alert)
    _dispatch_telegram(alert)
    _dispatch_email(alert)


def record_alert(trigger_type: str, target: Optional[dict], report: dict, extra_severity: Optional[str] = None,
                 anomalies: Optional[list[dict]] = None) -> dict:
    alert = {"id": uuid.uuid4().hex[:12], "created_at": _now_iso(), "target_id": (target or {}).get("id"),
             "target_label": (target or {}).get("label"), "trigger_type": trigger_type,
             "severity": extra_severity or _severity_from_report(report), "acknowledged": False, "report": report,
             "anomalies": anomalies or []}
    items = load_alerts()
    items.insert(0, alert)
    save_alerts(items)
    dispatch_alert(alert)
    return alert


def list_alerts(limit: int = 100, unacknowledged_only: bool = False) -> list[dict]:
    items = load_alerts()
    if unacknowledged_only:
        items = [a for a in items if not a.get("acknowledged")]
    return items[:limit]


def acknowledge_alert(alert_id: str) -> bool:
    items = load_alerts()
    for a in items:
        if a["id"] == alert_id:
            a["acknowledged"] = True
            save_alerts(items)
            return True
    return False


# --------------------------------------------------------------------------- sweep orchestration
def sweep_target(target: dict, engine: Any = None, provider: str = "auto") -> list[dict]:
    """Run the appropriate heartbeat/FIM check for one target, auto cross-reference CISA KEV, and
    raise + persist (+ dispatch) any AI Incident Alerts the fresh evidence warrants. Returns the
    alerts created this sweep (possibly empty - a clean sweep raises nothing)."""
    result = check_site(target) if target["kind"] == "website" else check_folder(target)
    anomalies, observed = result["anomalies"], result["observed"]
    kev_matches = kev_matches_for_target(target, result)
    prior_cves = set(target.get("matched_kev_cves") or [])
    new_cves = sorted({m["cve_id"] for m in kev_matches} - prior_cves)
    alerts_created: list[dict] = []
    base_trigger = "SITE_ANOMALY" if target["kind"] == "website" else "FIM_TAMPER"
    if anomalies:
        report = build_incident_report(base_trigger, target, anomalies, kev_matches, engine, provider)
        alerts_created.append(record_alert(base_trigger, target, report, extra_severity=worst_anomaly_severity(anomalies), anomalies=anomalies))
    if new_cves:
        kev_new = [m for m in kev_matches if m["cve_id"] in new_cves]
        kev_anomalies = [{"type": "NEW_CISA_KEV_EXPOSURE",
                          "severity": "CRITICAL" if m["known_ransomware_use"] == "Known" else "HIGH",
                          "detail": f"{m['cve_id']} ({m['product']}): {m['name']} newly matches this target's stack/dependencies"}
                         for m in kev_new]
        report = build_incident_report("NEW_CISA_KEV_EXPOSURE", target, kev_anomalies, kev_new, engine, provider)
        alerts_created.append(record_alert("NEW_CISA_KEV_EXPOSURE", target, report, extra_severity="CRITICAL", anomalies=kev_anomalies))
    new_baseline = dict(target.get("baseline") or {})
    if target["kind"] == "website":
        if observed.get("reachable"):
            new_baseline.update(observed)
    else:
        if "files" in observed:
            new_baseline["files"] = observed["files"]
    _update_target(target["id"], last_checked=_now_iso(), last_status="ok" if observed.get("reachable") else "unreachable",
                  baseline=new_baseline, matched_kev_cves=sorted({m["cve_id"] for m in kev_matches}))
    return alerts_created


def sweep_all(engine: Any = None, provider: str = "auto", only_due: bool = False) -> dict[str, Any]:
    """Sweep every enabled target (or only those whose `interval_seconds` has elapsed, when
    `only_due=True` - used by the background loop). Never raises: a single target's failure is
    recorded as its own MEDIUM-severity alert rather than aborting the rest of the sweep."""
    items, all_alerts, checked = load_watchlist(), [], 0
    now = time.time()
    for t in items:
        if not t.get("enabled", True):
            continue
        if only_due and t.get("last_checked"):
            try:
                last = datetime.fromisoformat(t["last_checked"]).timestamp()
                if now - last < t.get("interval_seconds", 300):
                    continue
            except ValueError:
                pass
        checked += 1
        try:
            all_alerts += sweep_target(t, engine, provider)
        except Exception as exc:
            offline = {"ai_used": False, "summary": f"Sentinel sweep failed for this target: {exc}",
                      "business_logic_risks": [], "priority_fixes": ["Investigate why this target could not be swept."],
                      "confidence": "low", "meta": {"provider": "offline", "model": "template"}, "kev_matches": [],
                      "dashboard": default_extended({}, [], 0)}
            all_alerts.append(record_alert("SWEEP_ERROR", t, offline, extra_severity="MEDIUM"))
    return {"targets_checked": checked, "alerts_created": all_alerts}


# --------------------------------------------------------------------------- optional background loop
_bg_thread: Optional[threading.Thread] = None
_bg_stop = threading.Event()


def start_background_loop(engine: Any = None) -> bool:
    """Start the periodic sweep thread iff SENTINEL_BACKGROUND_LOOP=1 is set. Safe to call
    unconditionally at API startup: a no-op (returns False) when the toggle is off."""
    global _bg_thread
    if os.getenv("SENTINEL_BACKGROUND_LOOP", "0") != "1":
        return False
    if _bg_thread and _bg_thread.is_alive():
        return True
    interval = max(30, int(os.getenv("SENTINEL_SWEEP_INTERVAL_SECONDS", "60") or 60))
    _bg_stop.clear()

    def _loop() -> None:
        while not _bg_stop.is_set():
            try:
                sweep_all(engine, only_due=True)
            except Exception:
                pass
            _bg_stop.wait(interval)

    _bg_thread = threading.Thread(target=_loop, name="sentinel-monitor", daemon=True)
    _bg_thread.start()
    return True


def stop_background_loop() -> None:
    _bg_stop.set()


def background_loop_running() -> bool:
    return bool(_bg_thread and _bg_thread.is_alive())
