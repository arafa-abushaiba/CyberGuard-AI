"""
Shared CISA KEV enrichment helper: every scanner (frontend, binary/REA, website, OpenAPI, ZIP batch)
calls `kev_matches_for(...)` with whatever it detected (tech stack names, CWE ids, vulnerability-class
keywords, import/API names) and gets back the KEV catalog entries that plausibly relate - each tagged
with its real CISA due date and "known to be used in ransomware" flag. Results are deduplicated by
CVE id and capped so a prompt or a UI table never explodes.

This never fabricates a CVE: every entry returned came from `ThreatIntel.search()` against the real,
persisted (live -> cached -> bundled) CISA KEV data.
"""
from __future__ import annotations

from typing import Any, Iterable

from backend.rag.threat_intel import get_threat_intel

MAX_TERMS = 6
MAX_RESULTS = 8
MIN_RELEVANCE = 0.30


def kev_matches_for(terms: Iterable[str], limit: int = MAX_RESULTS) -> list[dict[str, Any]]:
    """Search the local CISA KEV vector store for each term and return the best, deduplicated hits."""
    seen: dict[str, dict] = {}
    terms = [t for t in dict.fromkeys(t.strip() for t in terms if t and t.strip())][:MAX_TERMS]
    if not terms:
        return []
    try:
        ti = get_threat_intel()
        for term in terms:
            for hit in ti.search(term, n=4):
                if hit["relevance"] < MIN_RELEVANCE:
                    continue
                cur = seen.get(hit["cve_id"])
                if cur is None or hit["relevance"] > cur["relevance"]:
                    seen[hit["cve_id"]] = hit
    except Exception:
        return []            # the vector store is a bonus, never a hard dependency for any scanner
    ranked = sorted(seen.values(), key=lambda h: (h["known_ransomware_use"] == "Known", h["relevance"]), reverse=True)
    return [{"cve_id": h["cve_id"], "vendor": h["vendor"], "product": h["product"], "name": h["name"], "date_added": h["date_added"],
             "due_date": h["due_date"], "known_ransomware_use": h["known_ransomware_use"], "relevance": h["relevance"], "url": h["url"]}
            for h in ranked[:limit]]


def kev_prompt_block(matches: list[dict[str, Any]]) -> str:
    """Render KEV matches as a compact block to splice into an LLM prompt (empty string if none)."""
    if not matches:
        return ""
    lines = [f"- {m['cve_id']} ({m['vendor']} {m['product']}): {m['name']} - added to CISA KEV {m['date_added']}"
             + (", KNOWN RANSOMWARE USE" if m["known_ransomware_use"] == "Known" else "") for m in matches]
    return ("\n\nREAL CISA Known Exploited Vulnerabilities catalog entries that may relate to this finding "
            "(use only if genuinely relevant - do not force a connection):\n" + "\n".join(lines))
