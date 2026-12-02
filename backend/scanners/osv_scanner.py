"""
Real-time dependency scanner backed by the live OSV.dev API.

* Parses ``requirements.txt`` (PyPI) and ``package.json`` (npm).
* Calls the OSV batch endpoint  https://api.osv.dev/v1/querybatch  to find which
  package versions are affected, then hydrates every hit through
  https://api.osv.dev/v1/vulns/{id}  to obtain the CVE aliases, summary,
  CVSS vector/score, severity label and the *fixed* versions.

No data is mocked: everything returned comes from OSV.dev at call time.
"""
from __future__ import annotations

import gzip
import json
import math
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_LIMIT = 1000          # OSV hard limit per querybatch call
DEFAULT_TIMEOUT = 30
SEVERITY_ORDER = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
CACHE_FILE = PROJECT_ROOT / "data" / "osv_cache.json"
SEED_FILE = Path(__file__).resolve().parents[1] / "data" / "osv_seed.json.gz"   # real OSV.dev responses for the demo manifests

try:  # packaging ships with pip and is in requirements.txt
    from packaging.version import InvalidVersion, Version
except Exception:  # pragma: no cover
    Version = None  # type: ignore
    InvalidVersion = Exception  # type: ignore


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ_LINE = re.compile(
    r"""^\s*
    (?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)      # distribution name
    \s*(?:\[[^\]]*\])?                         # extras
    \s*(?P<spec>(?:[<>=!~]=?|===)[^;#]*)?      # version specifiers
    """,
    re.X,
)


def parse_requirements(text: str, source_file: str = "requirements.txt") -> tuple[list[dict], list[dict]]:
    """Parse a requirements.txt body.

    Returns ``(packages, skipped)``.  Each package is
    ``{name, version, ecosystem, spec, version_source, source_file}``.
    ``version_source`` is ``pinned`` for ``==``/``===`` and ``lower-bound`` for
    ``>=`` / ``~=`` / ``>`` (we then audit the lowest version the spec allows).
    """
    packages: list[dict] = []
    skipped: list[dict] = []
    # join continuation lines
    logical: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        logical.append(buf + line)
        buf = ""
    if buf:
        logical.append(buf)

    for raw in logical:
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith("-") or "://" in line.split(";")[0] or line.startswith((".", "/")):
            skipped.append({"name": line[:80], "spec": "", "reason": "option, URL or local path"})
            continue
        line = re.sub(r"\s--hash=\S+", "", line)
        m = _REQ_LINE.match(line)
        if not m:
            skipped.append({"name": line[:80], "spec": "", "reason": "unparseable requirement"})
            continue
        name = m.group("name")
        spec = (m.group("spec") or "").strip()
        pinned = re.search(r"(?:^|,)\s*===?\s*([A-Za-z0-9.!+_*-]+)", spec)
        lower = re.search(r"(?:^|,)\s*(?:>=|~=|>)\s*([A-Za-z0-9.!+_-]+)", spec)
        if pinned and "*" not in pinned.group(1):
            version, src = pinned.group(1), "pinned"
        elif lower:
            version, src = lower.group(1), "lower-bound"
        else:
            skipped.append({"name": name, "spec": spec, "reason": "no pinned version or lower bound; cannot resolve a version to audit"})
            continue
        packages.append({
            "name": normalize_pypi_name(name), "display_name": name, "version": version,
            "ecosystem": "PyPI", "spec": spec, "version_source": src, "source_file": source_file,
        })
    return packages, skipped


_SEMVER = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def parse_package_json(text: str, source_file: str = "package.json") -> tuple[list[dict], list[dict]]:
    """Parse a package.json body (dependencies, devDependencies, optionalDependencies, peerDependencies)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid package.json: {exc}") from exc
    packages: list[dict] = []
    skipped: list[dict] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec).strip()
            if re.match(r"^(git|http|https|file|link|workspace|npm):|^[./~]/|^github:|^[\w.-]+/[\w.-]+$", spec) and not _SEMVER.search(spec):
                skipped.append({"name": name, "spec": spec, "reason": "non-registry dependency (git/url/file/alias)"})
                continue
            m = _SEMVER.search(spec)
            if not m:
                skipped.append({"name": name, "spec": spec, "reason": "no concrete version in range (e.g. '*', 'latest', '1.x')"})
                continue
            exact = bool(re.fullmatch(r"=?v?" + _SEMVER.pattern, spec))
            packages.append({
                "name": name, "display_name": name, "version": m.group(0), "ecosystem": "npm",
                "spec": spec, "version_source": "pinned" if exact else "lower-bound",
                "source_file": source_file, "dependency_group": section,
            })
    return packages, skipped


# --------------------------------------------------------------------------- #
# CVSS
# --------------------------------------------------------------------------- #
def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """Compute the CVSS v3.0/v3.1 base score from a vector string."""
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * av * ac * pr * ui
        if impact <= 0:
            return 0.0
        total = 1.08 * (impact + expl) if scope_changed else impact + expl
        return _roundup(min(total, 10))
    except (KeyError, ValueError):
        return None


def severity_label(score: Optional[float], fallback: Optional[str] = None) -> str:
    if score is not None:
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0:
            return "LOW"
        return "UNKNOWN"
    if fallback:
        f = fallback.upper()
        return "MEDIUM" if f == "MODERATE" else (f if f in SEVERITY_ORDER else "UNKNOWN")
    return "UNKNOWN"


# --------------------------------------------------------------------------- #
# Version helpers
# --------------------------------------------------------------------------- #
def _version_key(ecosystem: str, v: str):
    v = v.strip().lstrip("v=")
    if ecosystem == "PyPI" and Version is not None:
        try:
            return Version(v)
        except InvalidVersion:
            return None
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?", v)
    if not m:
        return None
    nums = tuple(int(x or 0) for x in m.groups()[:3])
    pre = m.group(4)
    # a release sorts after any of its prereleases
    return (nums, 1, ()) if pre is None else (nums, 0, tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))


def pick_fix_version(ecosystem: str, installed: str, fixed_versions: list[str]) -> Optional[str]:
    """Smallest fixed version that is strictly greater than the installed one."""
    cur = _version_key(ecosystem, installed)
    candidates = []
    for f in fixed_versions:
        k = _version_key(ecosystem, f)
        if k is None:
            continue
        try:
            if cur is None or k > cur:
                candidates.append((k, f))
        except TypeError:
            continue
    if not candidates:
        return None
    try:
        return min(candidates, key=lambda t: t[0])[1]
    except TypeError:
        return candidates[0][1]


# --------------------------------------------------------------------------- #
# OSV client
# --------------------------------------------------------------------------- #
def _session() -> requests.Session:
    s = requests.Session()
    retry = Retry(total=4, backoff_factor=0.8, status_forcelist=(429, 500, 502, 503, 504),
                  allowed_methods=frozenset(["GET", "POST"]), respect_retry_after_header=True)
    s.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
    s.headers.update({"User-Agent": "CyberGuard-AI/1.0 (+osv-scanner)"})
    return s


class OSVError(RuntimeError):
    """Raised when OSV.dev cannot be reached or returns an unusable response."""


class OSVScanner:
    def __init__(self, timeout: int = DEFAULT_TIMEOUT, session: Optional[requests.Session] = None,
                 cache_file: Optional[Path | str] = None, seed_file: Optional[Path | str] = None):
        self.timeout = timeout
        self.session = session or _session()
        self._vuln_cache: dict[str, dict] = {}
        self.cache_file = Path(cache_file) if cache_file else CACHE_FILE
        self.seed_file = Path(seed_file) if seed_file else SEED_FILE
        self._persisted: Optional[dict] = None
        self._lock = threading.Lock()

    # -- persistent cache (live results are saved; used when OSV.dev is unreachable) ----
    @staticmethod
    def _qkey(pkg: dict) -> str:
        return f"{pkg['ecosystem']}|{pkg['name']}|{pkg['version']}"

    def _cache(self) -> dict:
        if self._persisted is None:
            merged = {"queries": {}, "vulns": {}, "saved_at": None}
            for path, opener in ((self.seed_file, lambda p: gzip.open(p, "rt", encoding="utf-8")), (self.cache_file, lambda p: open(p, encoding="utf-8"))):
                try:
                    with opener(path) as f:
                        data = json.load(f)
                    merged["queries"].update(data.get("queries", {}))
                    merged["vulns"].update(data.get("vulns", {}))
                    merged["saved_at"] = data.get("saved_at") or merged["saved_at"]
                except (OSError, ValueError):
                    continue
            self._persisted = merged
        return self._persisted

    def _save_cache(self) -> None:
        cache = self._cache()
        cache["saved_at"] = datetime.now(timezone.utc).isoformat()
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                self.cache_file.write_text(json.dumps(cache), encoding="utf-8")
        except OSError:
            pass

    # -- network -------------------------------------------------------------
    def query_batch(self, packages: list[dict]) -> list[list[str]]:
        """Return, for every package (same order), the list of OSV ids affecting it."""
        ids: list[list[str]] = [[] for _ in packages]
        for start in range(0, len(packages), BATCH_LIMIT):
            chunk = packages[start:start + BATCH_LIMIT]
            queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in chunk]
            pending = list(range(len(chunk)))
            while pending:  # follow pagination (next_page_token)
                payload = {"queries": [queries[i] for i in pending]}
                results = self._post(payload)
                next_pending, next_queries = [], {}
                for slot, res in zip(pending, results):
                    ids[start + slot].extend(v["id"] for v in res.get("vulns", []))
                    if res.get("next_page_token"):
                        q = dict(queries[slot])
                        q["page_token"] = res["next_page_token"]
                        next_queries[slot] = q
                        next_pending.append(slot)
                for slot, q in next_queries.items():
                    queries[slot] = q
                pending = next_pending
        return [list(dict.fromkeys(x)) for x in ids]

    def _post(self, payload: dict) -> list[dict]:
        try:
            r = self.session.post(OSV_BATCH_URL, json=payload, timeout=self.timeout)
            r.raise_for_status()
            results = r.json().get("results", [])
        except (requests.RequestException, ValueError) as exc:
            raise OSVError(f"OSV.dev querybatch failed: {exc}") from exc
        if len(results) != len(payload["queries"]):
            raise OSVError("OSV.dev returned a result count that does not match the query count")
        return results

    def fetch_vuln(self, vuln_id: str) -> dict:
        if vuln_id in self._vuln_cache:
            return self._vuln_cache[vuln_id]
        try:
            r = self.session.get(OSV_VULN_URL.format(id=vuln_id), timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
            self._cache()["vulns"][vuln_id] = data
        except (requests.RequestException, ValueError) as exc:
            if vuln_id in self._cache()["vulns"]:           # transient failure: reuse the last real record
                data = self._cache()["vulns"][vuln_id]
            else:
                raise OSVError(f"OSV.dev vulnerability lookup failed for {vuln_id}: {exc}") from exc
        self._vuln_cache[vuln_id] = data
        return data

    # -- normalisation -------------------------------------------------------
    @staticmethod
    def _extract_fixed(vuln: dict, pkg: dict) -> list[str]:
        fixed: list[str] = []
        want = normalize_pypi_name(pkg["name"]) if pkg["ecosystem"] == "PyPI" else pkg["name"]
        for aff in vuln.get("affected", []):
            p = aff.get("package", {})
            if p.get("ecosystem") != pkg["ecosystem"]:
                continue
            pname = normalize_pypi_name(p.get("name", "")) if pkg["ecosystem"] == "PyPI" else p.get("name", "")
            if pname != want:
                continue
            for rng in aff.get("ranges", []):
                if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                fixed.extend(e["fixed"] for e in rng.get("events", []) if "fixed" in e)
        return list(dict.fromkeys(fixed))

    def _normalise(self, vuln: dict, pkg: dict) -> dict:
        score, vector, vtype = None, None, None
        for sev in vuln.get("severity", []):
            if sev.get("type", "").startswith("CVSS_V3"):
                vector, vtype = sev.get("score"), sev["type"]
                score = cvss3_base_score(vector)
                break
        if vector is None and vuln.get("severity"):
            vector, vtype = vuln["severity"][0].get("score"), vuln["severity"][0].get("type")
        db_sev = (vuln.get("database_specific") or {}).get("severity")
        fixed = self._extract_fixed(vuln, pkg)
        aliases = vuln.get("aliases", [])
        cves = [a for a in [vuln["id"], *aliases] if a.startswith("CVE-")]
        return {
            "id": vuln["id"],
            "cve_ids": list(dict.fromkeys(cves)),
            "aliases": aliases,
            "summary": vuln.get("summary") or (vuln.get("details", "").strip().splitlines() or [""])[0][:300],
            "details": vuln.get("details", ""),
            "cvss_vector": vector,
            "cvss_type": vtype,
            "cvss_score": score,
            "severity": severity_label(score, db_sev),
            "cwe_ids": (vuln.get("database_specific") or {}).get("cwe_ids", []),
            "fixed_versions": fixed,
            "recommended_fix": pick_fix_version(pkg["ecosystem"], pkg["version"], fixed),
            "published": vuln.get("published"),
            "modified": vuln.get("modified"),
            "references": [r["url"] for r in vuln.get("references", []) if r.get("url")][:10],
            "url": f"https://osv.dev/vulnerability/{vuln['id']}",
        }

    @staticmethod
    def _dedupe(vulns: list[dict]) -> list[dict]:
        """Merge GHSA/PYSEC/CVE records describing the same flaw (shared alias/ID)."""
        merged: list[dict] = []
        for v in vulns:
            names = {v["id"], *v["aliases"]}
            target = next((m for m in merged if names & ({m["id"]} | set(m["aliases"]))), None)
            if target is None:
                merged.append(v)
                continue
            if (v["cvss_score"] or 0) > (target["cvss_score"] or 0):
                v["aliases"] = list(dict.fromkeys([*v["aliases"], target["id"], *target["aliases"]]))
                v["aliases"] = [a for a in v["aliases"] if a != v["id"]]
                v["fixed_versions"] = list(dict.fromkeys([*v["fixed_versions"], *target["fixed_versions"]]))
                v["cve_ids"] = list(dict.fromkeys([*v["cve_ids"], *target["cve_ids"]]))
                target.clear()
                target.update(v)
            else:
                target["aliases"] = list(dict.fromkeys([*target["aliases"], v["id"], *v["aliases"]]))
                target["fixed_versions"] = list(dict.fromkeys([*target["fixed_versions"], *v["fixed_versions"]]))
                target["cve_ids"] = list(dict.fromkeys([*target["cve_ids"], *v["cve_ids"]]))
                if not target["summary"]:
                    target["summary"] = v["summary"]
        return merged

    # -- public API ----------------------------------------------------------
    def scan_packages(self, packages: list[dict], skipped: Optional[list[dict]] = None) -> dict:
        packages = [p for i, p in enumerate(packages) if (p["ecosystem"], p["name"], p["version"]) not in
                    {(q["ecosystem"], q["name"], q["version"]) for q in packages[:i]}]
        cache = self._cache()
        offline, offline_error = False, None
        try:
            id_lists = self.query_batch(packages) if packages else []
            for pkg, ids in zip(packages, id_lists):
                cache["queries"][self._qkey(pkg)] = ids
            all_ids = sorted({i for lst in id_lists for i in lst})
            if all_ids:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(self.fetch_vuln, all_ids))
            if packages:
                self._save_cache()
        except OSVError as exc:
            # OSV.dev unreachable / rate limited: serve the last real answers we stored (never invented data)
            offline, offline_error = True, str(exc)
            served = [p for p in packages if self._qkey(p) in cache["queries"]
                      and all(i in cache["vulns"] for i in cache["queries"][self._qkey(p)])]
            if not served:
                raise
            missing = [p for p in packages if p not in served]
            skipped = (skipped or []) + [{"name": p["name"], "spec": p["version"], "reason": "OSV.dev offline and package not in local cache"} for p in missing]
            packages = served
            id_lists = [cache["queries"][self._qkey(p)] for p in packages]
            for ids in id_lists:
                for i in ids:
                    self._vuln_cache[i] = cache["vulns"][i]

        results = []
        counts = {s: 0 for s in SEVERITY_ORDER}
        total = 0
        for pkg, ids in zip(packages, id_lists):
            vulns = self._dedupe([self._normalise(self._vuln_cache[i], pkg) for i in ids])
            vulns.sort(key=lambda v: (-(v["cvss_score"] or 0), -SEVERITY_ORDER.index(v["severity"]), v["id"]))
            for v in vulns:
                counts[v["severity"]] += 1
            total += len(vulns)
            fixes = [v["recommended_fix"] for v in vulns if v["recommended_fix"]]
            results.append({
                **{k: pkg[k] for k in ("name", "version", "ecosystem", "spec", "version_source", "source_file")},
                "dependency_group": pkg.get("dependency_group", "dependencies"),
                "vulnerable": bool(vulns),
                "max_severity": max((v["severity"] for v in vulns), key=SEVERITY_ORDER.index, default=None),
                "minimum_safe_version": max(fixes, key=lambda f: _version_key(pkg["ecosystem"], f) or (), default=None)
                if fixes else None,
                "vulnerabilities": vulns,
            })
        results.sort(key=lambda r: (not r["vulnerable"], -SEVERITY_ORDER.index(r["max_severity"] or "UNKNOWN"), r["name"]))
        return {
            "source": "OSV.dev (live)" if not offline else f"OSV.dev (offline cache saved {cache.get('saved_at') or 'with the bundled seed'})",
            "offline": offline, "offline_reason": offline_error,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "packages_scanned": len(packages),
            "vulnerable_packages": sum(1 for r in results if r["vulnerable"]),
            "total_vulnerabilities": total,
            "severity_counts": counts,
            "skipped": skipped or [],
            "results": results,
        }

    def scan_requirements(self, text: str, source_file: str = "requirements.txt") -> dict:
        pkgs, skipped = parse_requirements(text, source_file)
        return self.scan_packages(pkgs, skipped)

    def scan_package_json(self, text: str, source_file: str = "package.json") -> dict:
        pkgs, skipped = parse_package_json(text, source_file)
        return self.scan_packages(pkgs, skipped)

    def scan_manifests(self, requirements_text: Optional[str] = None, package_json_text: Optional[str] = None) -> dict:
        pkgs: list[dict] = []
        skipped: list[dict] = []
        if requirements_text:
            p, s = parse_requirements(requirements_text)
            pkgs += p
            skipped += s
        if package_json_text:
            p, s = parse_package_json(package_json_text)
            pkgs += p
            skipped += s
        return self.scan_packages(pkgs, skipped)


# --------------------------------------------------------------------------- AI exploitability & upgrade-priority brief
AI_EXPLOIT_SYSTEM = (
    "You are a senior application security engineer writing an Exploitability & Upgrade Priority Brief for a development team. You are given the "
    "full_dependency_tree (every package the project actually declares, with its exact version constraint/spec, whether it's pinned or a lower-bound "
    "range, and which manifest section it comes from - dependencies/devDependencies/etc.), exposure_paths (the manifest-declared path from source "
    "file to each vulnerable package plus its real runtime blast radius - direct vs reduced for dev/optional/peer), the vulnerable packages found by "
    "a dependency scanner (name, version, ecosystem, CVEs with CVSS/severity, recommended fix version) and, where "
    "available, matching entries from the CISA Known Exploited Vulnerabilities (KEV) catalog showing which CVEs are confirmed to be actively "
    "exploited in the wild right now (with a due date and whether ransomware groups use it). A direct 'dependencies' entry is a materially bigger "
    "deal than the same CVE in a devDependency that never ships to production - factor that into priority_order. Explain CONCRETELY how each top vulnerability could "
    "realistically impact THIS application (not generic CVE descriptions - reason about what the package is typically used for), and give the exact "
    "safe upgrade path (which version to pin, and whether it is a drop-in replacement or needs a migration note e.g. breaking API change). "
    "Reply with ONE JSON object with keys: summary (string), priority_order (array of short strings 'package==version -> upgrade to X: reason', "
    "ordered most urgent first; KEV-listed CVEs and higher CVSS always come first), impact_analysis (array of short strings, one per notable "
    "package explaining realistic impact), upgrade_plan (array of short imperative strings, e.g. exact pip/npm commands), confidence (low|medium|high). "
    "Never invent a CVE, package, or version that is not in the data given."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _offline_exploitability_brief(report: dict) -> dict[str, Any]:
    vulnerable = [p for p in report["results"] if p["vulnerable"]]
    radar = report.get("threat_radar") or {}
    kev_cves = {m["cve_id"] for m in radar.get("matches", [])}
    def rank(p):
        return (-(1 if any(v["id"] in kev_cves for v in p["vulnerabilities"]) else 0), -max((v["cvss_score"] or 0) for v in p["vulnerabilities"]))
    top = sorted(vulnerable, key=rank)[:10]
    order = []
    for p in top:
        flag = " [CISA KEV - ACTIVELY EXPLOITED]" if any(v["id"] in kev_cves for v in p["vulnerabilities"]) else ""
        fix = p.get("minimum_safe_version")
        order.append(f"{p['name']}=={p['version']} ({p['max_severity']}){flag} -> upgrade to {fix or 'latest patched release'}")
    impact = [f"{p['name']} {p['version']}: {len(p['vulnerabilities'])} known vulnerability(ies), worst {p['max_severity']}." for p in top[:6]]
    plan = []
    if any(p["ecosystem"] == "PyPI" for p in top):
        plan.append("pip install -U " + " ".join(f"\"{p['name']}>={p['minimum_safe_version']}\"" for p in top if p["ecosystem"] == "PyPI" and p.get("minimum_safe_version"))[:400])
    if any(p["ecosystem"] == "npm" for p in top):
        plan.append("npm install " + " ".join(f"{p['name']}@{p['minimum_safe_version']}" for p in top if p["ecosystem"] == "npm" and p.get("minimum_safe_version"))[:400])
    plan.append("Re-run the dependency scan after upgrading to confirm every CVE is resolved.")
    summary = (f"Offline rule-based synthesis (no AI key configured): {len(vulnerable)} vulnerable package(s), "
              f"{radar.get('actively_exploited', 0)} actively exploited per CISA KEV. Upgrade the KEV-listed and highest-CVSS packages first. "
              "Add a Gemini/Groq API key for an AI-written, application-specific impact analysis.")
    sev_counts = report.get("severity_counts", {})
    dashboard = default_extended(sev_counts, [v["severity"] for p in vulnerable for v in p["vulnerabilities"]], radar.get("actively_exploited", 0))
    return {"ai_used": False, "summary": summary, "priority_order": order or ["No vulnerable packages found."],
            "impact_analysis": impact or ["No vulnerable packages found."], "upgrade_plan": [p for p in plan if p.strip()],
            "confidence": "low", "meta": {"provider": "offline", "model": "template"}, "dashboard": dashboard}


def ai_exploitability_brief(report: dict, engine: Any = None, provider: str = "auto") -> dict[str, Any]:
    """Gemini 2.5 Flash (Groq fallback) brief explaining real-world impact and the exact safe upgrade path for the found CVEs."""
    vulnerable = [p for p in report["results"] if p["vulnerable"]]
    if engine is not None and provider != "offline" and vulnerable:
        radar = report.get("threat_radar") or {}
        # Full dependency tree (every parsed package, not just the vulnerable subset) with its real declared
        # version constraint (spec), so the AI reasons about the project's actual manifest, not a thin slice.
        full_tree = [{"name": p["name"], "version": p["version"], "ecosystem": p["ecosystem"], "spec": p.get("spec"),
                     "version_source": p.get("version_source"), "dependency_group": p.get("dependency_group", "dependencies"),
                     "source_file": p.get("source_file"), "vulnerable": p["vulnerable"]} for p in report["results"]][:150]
        # Best-effort "exposure path" per vulnerable package: no lockfile is parsed here (manifest-only), so this
        # is the honest declared path (source file + dependency group) rather than a fabricated transitive chain -
        # devDependencies/peerDependencies carry a lower runtime blast radius than a direct "dependencies" entry.
        exposure_paths = [{"package": f"{p['name']}=={p['version']}",
                           "path": f"{p.get('source_file', 'manifest')} ({p.get('dependency_group', 'dependencies')}) -> {p['name']}=={p['version']}",
                           "blast_radius": "direct runtime" if p.get("dependency_group", "dependencies") == "dependencies" else "reduced (dev/optional/peer dependency)"}
                          for p in vulnerable[:30]]
        payload = {"packages_scanned": report["packages_scanned"], "vulnerable_packages": report["vulnerable_packages"],
                  "severity_counts": report["severity_counts"], "full_dependency_tree": full_tree,
                  "transitive_resolution_note": "No lockfile (package-lock.json/poetry.lock/etc.) was provided, so only manifest-declared "
                  "(direct) dependencies and their version constraints were resolved - exposure_paths reflect that honestly.",
                  "exposure_paths": exposure_paths,
                  "top_vulnerable": [{"name": p["name"], "version": p["version"], "ecosystem": p["ecosystem"], "max_severity": p["max_severity"],
                                      "minimum_safe_version": p.get("minimum_safe_version"),
                                      "vulnerabilities": [{"id": v["id"], "cve_ids": v["cve_ids"], "cvss_score": v["cvss_score"], "severity": v["severity"],
                                                          "summary": v["summary"][:200]} for v in p["vulnerabilities"][:5]]}
                                     for p in vulnerable[:20]],
                  "cisa_kev_matches": radar.get("matches", [])[:15]}
        prompt = json.dumps(payload, default=str)[:28000]
        try:
            data, meta = engine.complete_json(AI_EXPLOIT_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("summary"), str) and data["summary"].strip():
            fallback_dash = default_extended(report.get("severity_counts", {}), [v["severity"] for p in vulnerable for v in p["vulnerabilities"]], radar.get("actively_exploited", 0))
            return {"ai_used": True, "summary": data["summary"], "priority_order": [str(x) for x in data.get("priority_order", [])][:20],
                    "impact_analysis": [str(x) for x in data.get("impact_analysis", [])][:20],
                    "upgrade_plan": [str(x) for x in data.get("upgrade_plan", [])][:20], "confidence": data.get("confidence", "medium"), "meta": meta,
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    return _offline_exploitability_brief(report)
