"""
Threat-intelligence RAG over the CISA Known Exploited Vulnerabilities (KEV) catalog.

* Persistent local vector store: ChromaDB at  ./data/chroma_threat_intel
* Live source:  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
* Offline resilience (presentation-proof): live feed -> last cached download
  (data/cisa_kev_cache.json) -> bundled real KEV snapshot (backend/data/kev_snapshot.json.gz).
  The store is therefore never empty and a query never blocks on the network.
* Embeddings are computed locally with a deterministic feature-hashing model (no model
  download, no API key, works offline).  Vectors are passed to Chroma explicitly, so the
  code does not depend on Chroma's pluggable embedding-function API.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DIR = PROJECT_ROOT / "data" / "chroma_threat_intel"
CACHE_FILE = PROJECT_ROOT / "data" / "cisa_kev_cache.json"
META_FILE = PROJECT_ROOT / "data" / "threat_intel_meta.json"
BUNDLED = Path(__file__).resolve().parents[1] / "data" / "kev_snapshot.json.gz"
DIM = 512
STALE_AFTER_S = 12 * 3600
COLLECTION = "cisa_kev"
_TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]*")
_STOP = {"the", "a", "an", "of", "in", "to", "and", "or", "for", "is", "are", "that", "this", "with", "via", "by", "on", "as", "be", "can", "may", "an"}


# --------------------------------------------------------------------------- #
# Local embeddings
# --------------------------------------------------------------------------- #
def embed(text: str) -> list[float]:
    """Signed feature hashing of unigrams + bigrams with sublinear TF, L2-normalised."""
    toks = [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]
    feats = toks + [f"{a}_{b}" for a, b in zip(toks, toks[1:])]
    counts = Counter(feats)
    vec = [0.0] * DIM
    for f, c in counts.items():
        h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=8).digest(), "big")
        idx, sign = h % DIM, 1.0 if (h >> 63) & 1 else -1.0
        vec[idx] += sign * (1.0 + math.log(c))
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def lex_tokens(text: str) -> list[str]:
    """Lexical tokens for BM25: also emit the version-less stem (log4j2 -> log4j, struts2 -> struts)."""
    out: list[str] = []
    for t in _TOKEN.findall(text.lower()):
        if t in _STOP:
            continue
        out.append(t)
        stem = t.rstrip("0123456789")
        if stem and stem != t and len(stem) > 2:
            out.append(stem)
    return out


def _doc_text(v: dict) -> str:
    return (f"{v.get('cveID', '')} {v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')}. "
            f"{v.get('shortDescription', '')} CWE: {' '.join(v.get('cwes') or [])}")


def _meta(v: dict) -> dict:
    return {"cve_id": v.get("cveID", ""), "vendor": v.get("vendorProject") or "", "product": v.get("product") or "",
            "name": v.get("vulnerabilityName") or "", "date_added": v.get("dateAdded") or "", "due_date": v.get("dueDate") or "",
            "ransomware": v.get("knownRansomwareCampaignUse") or "Unknown", "cwes": ",".join(v.get("cwes") or []),
            "required_action": (v.get("requiredAction") or "")[:600], "description": (v.get("shortDescription") or "")[:1200]}


def _record(m: dict) -> dict:
    return {"cve_id": m["cve_id"], "vendor": m["vendor"], "product": m["product"], "name": m["name"], "date_added": m["date_added"],
            "due_date": m["due_date"], "known_ransomware_use": m["ransomware"], "cwes": [c for c in m["cwes"].split(",") if c],
            "required_action": m["required_action"], "description": m["description"],
            "url": f"https://nvd.nist.gov/vuln/detail/{m['cve_id']}"}


class ThreatIntel:
    def __init__(self, persist_dir: Optional[Path | str] = None, cache_file: Optional[Path | str] = None,
                 meta_file: Optional[Path | str] = None, url: str = KEV_URL, timeout: int = 25):
        self.dir = Path(persist_dir) if persist_dir else DEFAULT_DIR
        self.cache_file = Path(cache_file) if cache_file else CACHE_FILE
        self.meta_file = Path(meta_file) if meta_file else META_FILE
        self.url, self.timeout = url, timeout
        self._lock = threading.RLock()
        self._col = None
        self._bg: Optional[threading.Thread] = None

    # ---- storage -------------------------------------------------------------
    @property
    def collection(self):
        with self._lock:
            if self._col is None:
                import chromadb
                from chromadb.config import Settings
                self.dir.mkdir(parents=True, exist_ok=True)
                client = chromadb.PersistentClient(path=str(self.dir), settings=Settings(anonymized_telemetry=False))
                try:
                    self._col = client.get_or_create_collection(COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"})
                except TypeError:
                    self._col = client.get_or_create_collection(COLLECTION, metadata={"hnsw:space": "cosine"})
            return self._col

    def _read_meta(self) -> dict:
        try:
            return json.loads(self.meta_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _write_meta(self, meta: dict) -> None:
        self.meta_file.parent.mkdir(parents=True, exist_ok=True)
        self.meta_file.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    # ---- catalog acquisition (live -> cache -> bundled) ----------------------------
    def fetch_live(self) -> dict:
        r = requests.get(self.url, timeout=self.timeout, headers={"User-Agent": "CyberGuard-AI/1.0"})
        r.raise_for_status()
        data = r.json()
        if not isinstance(data.get("vulnerabilities"), list) or not data["vulnerabilities"]:
            raise ValueError("unexpected KEV feed structure")
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.cache_file.write_text(json.dumps(data), encoding="utf-8")
        return data

    def load_catalog(self, allow_live: bool = True) -> tuple[dict, str, Optional[str]]:
        """Return (catalog, source, error).  source in live | cache | bundled."""
        err = None
        if allow_live:
            try:
                return self.fetch_live(), "live", None
            except (requests.RequestException, ValueError, OSError) as exc:
                err = f"{type(exc).__name__}: {str(exc)[:160]}"
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
            if data.get("vulnerabilities"):
                return data, "cache", err
        except (OSError, ValueError):
            pass
        with gzip.open(BUNDLED, "rt", encoding="utf-8") as f:
            return json.load(f), "bundled", err

    # ---- ingestion -----------------------------------------------------------------
    def _ingest(self, catalog: dict, source: str, error: Optional[str]) -> dict:
        vulns = [v for v in catalog["vulnerabilities"] if v.get("cveID")]
        col = self.collection
        for i in range(0, len(vulns), 400):
            chunk = vulns[i:i + 400]
            col.upsert(ids=[v["cveID"] for v in chunk], documents=[_doc_text(v) for v in chunk],
                       embeddings=[embed(_doc_text(v)) for v in chunk], metadatas=[_meta(v) for v in chunk])
        meta = {"source": source, "fetched_at": datetime.now(timezone.utc).isoformat(), "catalog_version": catalog.get("catalogVersion"),
                "catalog_released": catalog.get("dateReleased"), "count": col.count(), "last_error": error}
        self._write_meta(meta)
        return meta

    def refresh(self, force: bool = False, allow_live: bool = True) -> dict:
        """Synchronous refresh.  Never raises for network problems: falls back to cache/bundled data."""
        with self._lock:
            meta = self._read_meta()
            populated = self.collection.count() > 0
            fresh = populated and meta.get("source") == "live" and \
                (time.time() - datetime.fromisoformat(meta["fetched_at"]).timestamp()) < STALE_AFTER_S
            if fresh and not force:
                return {**meta, "refreshed": False}
            catalog, source, err = self.load_catalog(allow_live=allow_live)
            if populated and source != "live" and not force and meta.get("source") in ("live", "cache"):
                # keep the better data already persisted; just note the failed attempt
                meta.update({"last_error": err, "last_attempt": datetime.now(timezone.utc).isoformat()})
                self._write_meta(meta)
                return {**meta, "refreshed": False}
            return {**self._ingest(catalog, source, err), "refreshed": True}

    def ensure_ready(self) -> dict:
        """Fast path: guarantee a populated store without touching the network (bundled/cached data)."""
        with self._lock:
            if self.collection.count() == 0:
                catalog, source, err = self.load_catalog(allow_live=False)
                self._ingest(catalog, source, err)
            return self._read_meta()

    def start_background_refresh(self) -> None:
        """Populate offline immediately, then try the live CISA feed in a daemon thread."""
        self.ensure_ready()
        if self._bg and self._bg.is_alive():
            return
        self._bg = threading.Thread(target=lambda: self.refresh(), name="kev-refresh", daemon=True)
        self._bg.start()

    # ---- queries -------------------------------------------------------------------
    def _bm25_index(self) -> dict:
        """In-memory BM25 index over the stored documents (rebuilt after every ingestion)."""
        col = self.collection
        n = col.count()
        if getattr(self, "_bm25", None) and self._bm25["n"] == n:
            return self._bm25
        res = col.get(include=["documents", "metadatas"])
        docs = [lex_tokens(d) for d in res["documents"]]
        df: Counter = Counter()
        for d in docs:
            df.update(set(d))
        self._bm25 = {"n": n, "ids": res["ids"], "metas": res["metadatas"], "tf": [Counter(d) for d in docs],
                      "len": [len(d) for d in docs], "df": df, "avg": (sum(len(d) for d in docs) / max(len(docs), 1)) or 1.0}
        return self._bm25

    def search(self, query: str, n: int = 5) -> list[dict]:
        """Hybrid retrieval: BM25 lexical score fused with dense (hashed-embedding cosine, Chroma) similarity."""
        self.ensure_ready()
        n = max(1, min(n, 25))
        dense = self.collection.query(query_embeddings=[embed(query)], n_results=min(60, max(self.collection.count(), 1)), include=["metadatas", "distances"])
        dense_sim = {m["cve_id"]: max(0.0, 1.0 - float(d)) for m, d in zip(dense["metadatas"][0], dense["distances"][0])}
        ix = self._bm25_index()
        q = lex_tokens(query)
        scores = []
        for i, tf in enumerate(ix["tf"]):
            sc = 0.0
            for t in q:
                if t in tf:
                    idf = math.log(1 + (ix["n"] - ix["df"][t] + 0.5) / (ix["df"][t] + 0.5))
                    sc += idf * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * ix["len"][i] / ix["avg"]))
            scores.append(sc)
        bm = {ix["metas"][i]["cve_id"]: scores[i] for i in sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)[:60] if scores[i] > 0}
        bm_max = max(bm.values(), default=1.0)
        sim_max = max(dense_sim.values(), default=1.0) or 1.0
        # score-level fusion: lexical evidence (exact product / CVE / term hits) dominates, dense similarity breaks ties
        fused = {cid: 0.75 * bm.get(cid, 0.0) / bm_max + 0.25 * dense_sim.get(cid, 0.0) / sim_max for cid in set(bm) | set(dense_sim)}
        meta_by_id = {m["cve_id"]: m for m in ix["metas"]}
        top = sorted(fused.items(), key=lambda kv: kv[1], reverse=True)[:n]
        best = top[0][1] if top else 1.0
        return [{**_record(meta_by_id[cid]), "relevance": round(sc / best, 3)} for cid, sc in top if cid in meta_by_id]

    def lookup(self, cve_ids: list[str]) -> dict[str, dict]:
        self.ensure_ready()
        ids = sorted({c.upper() for c in cve_ids if c})
        found: dict[str, dict] = {}
        for i in range(0, len(ids), 200):
            res = self.collection.get(ids=ids[i:i + 200], include=["metadatas"])
            for m in res["metadatas"] or []:
                found[m["cve_id"]] = _record(m)
        return found

    def radar(self, osv_report: dict) -> dict:
        """Cross-reference an OSV scan with KEV: a CVE in KEV is *actively exploited in the wild*."""
        cves = {c for r in osv_report.get("results", []) for v in r.get("vulnerabilities", []) for c in v.get("cve_ids", [])}
        hits = self.lookup(sorted(cves))
        matches = []
        for r in osv_report.get("results", []):
            for v in r.get("vulnerabilities", []):
                for c in v.get("cve_ids", []):
                    if c in hits:
                        matches.append({"package": r["name"], "version": r["version"], "ecosystem": r["ecosystem"], "osv_id": v["id"],
                                        "recommended_fix": v.get("recommended_fix"), "cvss_score": v.get("cvss_score"), **hits[c]})
        return {"checked_cves": len(cves), "actively_exploited": len(matches), "matches": matches,
                "source": self._read_meta().get("source"), "catalog_version": self._read_meta().get("catalog_version")}

    def stats(self) -> dict:
        self.ensure_ready()
        res = self.collection.get(include=["metadatas"])
        metas = res["metadatas"]
        meta = self._read_meta()
        vendors = Counter(m["vendor"] for m in metas)
        years = Counter(m["date_added"][:4] for m in metas if m["date_added"])
        cwes = Counter(c for m in metas for c in m["cwes"].split(",") if c)
        recent = sorted(metas, key=lambda m: m["date_added"], reverse=True)[:8]
        return {"count": len(metas), "source": meta.get("source"), "fetched_at": meta.get("fetched_at"), "catalog_version": meta.get("catalog_version"),
                "last_error": meta.get("last_error"), "ransomware_linked": sum(1 for m in metas if m["ransomware"] == "Known"),
                "top_vendors": vendors.most_common(10), "added_per_year": sorted(years.items()), "top_cwes": cwes.most_common(8),
                "recent": [_record(m) for m in recent], "persist_dir": str(self.dir)}


_instance: Optional[ThreatIntel] = None


def get_threat_intel() -> ThreatIntel:
    global _instance
    if _instance is None:
        _instance = ThreatIntel()
    return _instance
