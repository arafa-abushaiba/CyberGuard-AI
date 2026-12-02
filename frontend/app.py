"""
CyberGuard AI - SOC dashboard (Streamlit, dark mode).

    streamlit run frontend/app.py --server.port 8501

The UI calls the FastAPI backend over HTTP (default http://127.0.0.1:8000).  If the API is
not reachable it transparently falls back to calling the very same FastAPI app in-process,
so the dashboard still works stand-alone.
"""
from __future__ import annotations

from pathlib import Path

from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / ".env", override=True)

import difflib
import html
import json
import os
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import plotly.graph_objects as go
import requests
import streamlit as st
import streamlit.components.v1 as components

from frontend.ai_dashboard import render_ai_dashboard
from frontend.guide_content import AR, ARCH_DOT, EN

SEV_KEYS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _sev_counts(items: list[dict], key: str = "severity") -> dict[str, int]:
    return {s: sum(1 for it in items if str(it.get(key, "")).upper() == s) for s in SEV_KEYS}

API_URL = os.getenv("CYBERGUARD_API", "http://127.0.0.1:8000")
SAMPLES = ROOT / "demo_samples"
SEV_COLORS = {"CRITICAL": "#ff4d6d", "HIGH": "#ff9f43", "MEDIUM": "#feca57", "LOW": "#54a0ff", "UNKNOWN": "#8395a7",
              "error": "#ff4d6d", "warning": "#feca57", "note": "#54a0ff"}
PLOT = dict(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font=dict(color="#e6edf7"),
            margin=dict(l=10, r=10, t=40, b=10))

st.set_page_config(page_title="CyberGuard AI - SOC", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown("""
<style>
.block-container{padding-top:1.2rem;max-width:1500px}
h1,h2,h3{letter-spacing:.2px}
.cg-hero{background:linear-gradient(120deg,#0f1b3d 0%,#0b2a2f 100%);border:1px solid #1f2d55;border-radius:14px;padding:18px 24px;margin-bottom:14px}
.cg-hero h1{margin:0;font-size:1.7rem}.cg-hero p{margin:4px 0 0;color:#9fb0d0}
.cg-card{background:#121a30;border:1px solid #1f2d55;border-radius:12px;padding:14px 16px}
.cg-badge{display:inline-block;padding:3px 12px;border-radius:999px;font-weight:700;font-size:.85rem;letter-spacing:.5px}
.cg-ok{background:#0d3b2e;color:#3ef0b5;border:1px solid #167a5c}.cg-warn{background:#3b320d;color:#ffd866;border:1px solid #7a6516}
.cg-bad{background:#3b0d18;color:#ff7b92;border:1px solid #7a1630}.cg-info{background:#0d2a3b;color:#6cc7ff;border:1px solid #16597a}
.cg-hash{font-family:monospace;font-size:.8rem;color:#00d4aa;word-break:break-all}
div[data-testid="stMetric"]{background:#121a30;border:1px solid #1f2d55;border-radius:10px;padding:10px 14px}
.rtl{direction:rtl;text-align:right;font-size:1.02rem;line-height:1.9}.rtl ul,.rtl ol{direction:rtl}
.rtl pre,.rtl code{direction:ltr;text-align:left}.rtl table{direction:rtl}
button[kind="primary"]{font-weight:700}
</style>""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- backend client
@st.cache_resource(show_spinner=False)
def _local_client():
    from fastapi.testclient import TestClient
    from backend.main import app
    return TestClient(app)


def api(path: str, payload: dict | None = None, method: str = "POST", timeout: int = 240) -> tuple[bool, dict | list | str]:
    """Call the backend (HTTP first, in-process fallback).  Returns (ok, json_or_error_text)."""
    try:
        r = requests.request(method, API_URL + path, json=payload, timeout=(1.5, timeout))
        st.session_state["api_mode"] = "HTTP " + API_URL
    except requests.RequestException:
        st.session_state["api_mode"] = "in-process (API server not reachable)"
        c = _local_client()
        r = c.get(path) if method == "GET" else c.post(path, json=payload)
    try:
        body = r.json()
    except ValueError:
        body = r.text
    if r.status_code >= 400:
        detail = body.get("detail", body) if isinstance(body, dict) else body
        if isinstance(detail, dict):
            detail = detail.get("error", json.dumps(detail)[:500])
        return False, str(detail)
    return True, body


def _chunks(fileobj, size: int = 4 * 1024 * 1024):
    fileobj.seek(0)
    while True:
        chunk = fileobj.read(size)
        if not chunk:
            return
        yield chunk


def api_stream(fileobj, filename: str, params: dict | None = None, timeout: int = 3600) -> tuple[bool, dict | str]:
    """Stream a (possibly 1 GB) file to the backend as a chunked raw body - no base64, no second in-memory copy."""
    q = {"filename": filename, **(params or {})}
    try:
        r = requests.post(API_URL + "/api/analyze/upload-stream", params=q, data=_chunks(fileobj), timeout=(1.5, timeout),
                          headers={"Content-Type": "application/octet-stream"})
        st.session_state["api_mode"] = "HTTP " + API_URL
    except requests.RequestException:
        st.session_state["api_mode"] = "in-process (API server not reachable)"
        r = _local_client().post("/api/analyze/upload-stream", params=q, content=_chunks(fileobj), headers={"Content-Type": "application/octet-stream"})
    try:
        body = r.json()
    except ValueError:
        body = r.text
    if r.status_code >= 400:
        return False, str(body.get("detail", body) if isinstance(body, dict) else body)
    return True, body


def api_bytes(path: str, timeout: int = 600) -> bytes | None:
    try:
        r = requests.get(API_URL + path, timeout=(1.5, timeout))
    except requests.RequestException:
        r = _local_client().get(path)
    return r.content if r.status_code == 200 else None


def read_sample(name: str) -> str:
    try:
        return (SAMPLES / name).read_text(encoding="utf-8")
    except OSError:
        return ""


# --------------------------------------------------------------------------- helpers
_NEW_ST = tuple(int(x) for x in st.__version__.split(".")[:2]) >= (1, 50)


def S() -> dict:
    """Version-proof 'stretch to container' keyword for Streamlit widgets."""
    return {"width": "stretch"} if _NEW_ST else {"use_container_width": True}


def render_html(markup: str, height: int) -> None:
    """Render a self-contained (already HTML-escaped) document in an iframe."""
    if hasattr(st, "iframe"):
        st.iframe(markup, height=height)
    else:
        components.html(markup, height=height, scrolling=True)


def badge(text: str, kind: str = "info") -> str:
    return f'<span class="cg-badge cg-{kind}">{html.escape(text)}</span>'


def side_by_side(a: str, b: str, left="Original (vulnerable)", right="Patched (verified)") -> str:
    al, bl = a.splitlines(), b.splitlines()
    sm = difflib.SequenceMatcher(None, al, bl, autojunk=False)
    rows = []
    cell = lambda n, t, cls: f'<td class="n">{n if n else ""}</td><td class="c {cls}">{html.escape(t) if t is not None else ""}</td>'
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        for k in range(max(i2 - i1, j2 - j1)):
            li, rj = i1 + k, j1 + k
            L = al[li] if li < i2 else None
            R = bl[rj] if rj < j2 else None
            lc = "del" if tag in ("replace", "delete") and L is not None else ""
            rc = "add" if tag in ("replace", "insert") and R is not None else ""
            rows.append(f"<tr>{cell(li + 1 if L is not None else '', L, lc)}{cell(rj + 1 if R is not None else '', R, rc)}</tr>")
    return f"""<html><head><style>
body{{margin:0;background:#0a0f1e;color:#e6edf7;font-family:Consolas,Menlo,monospace;font-size:12.5px}}
table{{border-collapse:collapse;width:100%;table-layout:fixed}}th{{background:#16315a;padding:6px;position:sticky;top:0;text-align:left}}
td{{vertical-align:top;padding:1px 6px;white-space:pre-wrap;word-break:break-all}}td.n{{width:34px;color:#5d6d94;text-align:right;background:#0d1428}}
td.c{{width:calc(50% - 34px)}}td.del{{background:#3b1219;color:#ffb3c0}}td.add{{background:#0f3322;color:#9af5c5}}
</style></head><body><table><tr><th colspan=2>{html.escape(left)}</th><th colspan=2>{html.escape(right)}</th></tr>{''.join(rows)}</table></body></html>"""


def donut(labels: list[str], values: list[int], title: str, colors: list[str] | None = None) -> go.Figure:
    fig = go.Figure(go.Pie(labels=labels, values=values, hole=.62, marker=dict(colors=colors or [SEV_COLORS.get(l, "#00d4aa") for l in labels]),
                           textinfo="value", sort=False))
    fig.update_layout(title=title, height=300, showlegend=True, **PLOT)
    return fig


def gauge(value: int, title: str, ref: int | None = None) -> go.Figure:
    color = "#3ef0b5" if value >= 80 else "#feca57" if value >= 50 else "#ff4d6d"
    fig = go.Figure(go.Indicator(mode="gauge+number" + ("+delta" if ref is not None else ""), value=value, title={"text": title},
                                 delta={"reference": ref, "increasing": {"color": "#3ef0b5"}} if ref is not None else None,
                                 gauge={"axis": {"range": [0, 100]}, "bar": {"color": color}, "bgcolor": "#121a30",
                                        "steps": [{"range": [0, 50], "color": "#2a1320"}, {"range": [50, 80], "color": "#2a2513"}, {"range": [80, 100], "color": "#10281f"}]}))
    fig.update_layout(height=260, **PLOT)
    return fig


def set_state(**kw) -> None:
    for k, v in kw.items():
        st.session_state[k] = v


for key, default in (("code_input", ""), ("req_input", ""), ("pkg_input", ""), ("spec_input", ""), ("hv", None), ("sast", None),
                     ("osv", None), ("oa", None), ("intel_hits", None), ("seal", None), ("up_res", None), ("url_res", None), ("url_err", None), ("fname", "vulnerable_app.py"), ("pending_demo", None), ("pending_url", False), ("folder_path", "")):
    st.session_state.setdefault(key, default)

# --------------------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown("## 🛡️ CyberGuard AI")
    st.caption("Autonomous Self-Healing & Formal Verification Security System")
    st.markdown("### ⚡ 1-click demo samples")
    st.button("📄 Vulnerable Flask app", **S(), on_click=set_state, kwargs={"code_input": read_sample("vulnerable_app.py"), "hv": None, "sast": None})
    st.button("📦 Vulnerable requirements", **S(), on_click=set_state, kwargs={"req_input": read_sample("vulnerable_requirements.txt"), "osv": None})
    st.button("🌐 Vulnerable OpenAPI spec", **S(), on_click=set_state, kwargs={"spec_input": read_sample("vulnerable_openapi.yaml"), "oa": None})
    st.button("🚀 Load ALL samples", type="primary", **S(), on_click=set_state,
              kwargs={"code_input": read_sample("vulnerable_app.py"), "req_input": read_sample("vulnerable_requirements.txt"),
                      "spec_input": read_sample("vulnerable_openapi.yaml"), "hv": None, "sast": None, "osv": None, "oa": None})
    st.markdown("##### 🧬 New-feature demos")
    st.button("⚛️ Vulnerable React JSX", **S(), on_click=set_state, kwargs={"pending_demo": "react"})
    st.button("🧪 REA Binary (.pyc)", **S(), on_click=set_state, kwargs={"pending_demo": "pyc"})
    st.button("🗂️ Full-Stack ZIP Project", **S(), on_click=set_state, kwargs={"pending_demo": "zip"})
    st.divider()
    st.markdown("### 🧭 System status")
    ok, health = api("/health", method="GET", timeout=10)
    if ok and isinstance(health, dict):
        llm = health["llm"]
        st.markdown(f"**Backend:** `{st.session_state.get('api_mode', '?')}`")
        st.markdown("**Gemini 3.5 Flash:** " + (badge("key set", "ok") if llm["gemini"]["configured"] else badge("no key", "warn")), unsafe_allow_html=True)
        st.markdown("**Groq Llama 3.3 70B:** " + (badge("key set", "ok") if llm["groq"]["configured"] else badge("no key", "warn")), unsafe_allow_html=True)
        st.markdown("**Offline rule engine:** " + badge("always on", "ok"), unsafe_allow_html=True)
        ti = health["threat_intel"]
        st.markdown(f"**CISA KEV store:** {ti.get('entries', '?')} CVEs · source `{ti.get('source', '?')}`")
        if llm["cooldowns"]:
            st.caption("Cooling down: " + ", ".join(f"{k} ({v:.0f}s)" for k, v in llm["cooldowns"].items()))
    else:
        st.error(f"Backend problem: {health}")
    st.caption("No key? No internet? No problem - every layer degrades gracefully.")

st.markdown("""<div class="cg-hero"><h1>🛡️ CyberGuard AI — Security Operations Center</h1>
<p>Detect · Self-heal · Formally verify · Threat-intel enrich &nbsp;|&nbsp; Z3 proofs + exploit sandbox + SHA-256 certificates</p></div>""", unsafe_allow_html=True)

tab1, tab2, tab3, tab5, tab4 = st.tabs(["🛠️ Self-Healer & Formal Verifier", "🌐 OpenAPI / Swagger Auditor", "📦 Dependencies & CISA KEV Radar",
                                       "🛡️ Live Sentinel", "📚 Architecture & Defense Guide"])

# =========================================================================== shared renderers (uploads / URL / GitHub)
UPLOAD_TYPES = ["py", "jsx", "tsx", "js", "ts", "html", "pyc", "exe", "dll", "so", "elf", "zip"]
SEV_BADGE = {"CRITICAL": "bad", "HIGH": "bad", "MEDIUM": "warn", "LOW": "info", "PASS": "ok"}


def b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode("ascii")


def new_upload(up, slot: str) -> bool:
    """True once per newly selected file (Streamlit reruns the script on every interaction)."""
    sig = f"{up.name}:{up.size}:{getattr(up, 'file_id', '')}"
    if st.session_state.get(slot) == sig:
        return False
    st.session_state[slot] = sig
    return True


def render_binary(rep: dict, key: str) -> None:
    info, risk = rep["info"], rep["risk"]
    kind = "bad" if risk["score"] >= 70 else "warn" if risk["score"] >= 40 else "ok"
    st.markdown(f"### 🧬 Reverse-engineering report: `{rep['file']}` &nbsp; {badge(risk['verdict'], kind)} &nbsp; "
                f"{badge(info['format'] + ' · ' + str(info.get('kind', '')) + ' · ' + str(info.get('arch', info.get('python_version_approx', ''))), 'info')}", unsafe_allow_html=True)
    st.caption(rep["safety"])
    ai, meta = rep["ai_report"], rep["ai_meta"]
    ind = rep["indicators"]
    render_ai_dashboard(
        {**ai, "meta": meta}, headline=["summary", "behavior_assessment"],
        sections=[("🛠️ Remediation", "remediation"), ("🔎 IOCs", "iocs")],
        severity_counts=_sev_counts(rep["triage"]["flags"]), key=key,
        scanner_name="Binary REA Scanner", target=rep["file"])
    with st.expander("Decompiled source / pseudocode", expanded=False):
        st.code(ai["decompiled_source"], language="python" if info["format"] == "PYC" else "c")

    with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
        g1, g2 = st.columns([1, 2])
        g1.plotly_chart(gauge(100 - risk["score"], "Safety score (100 = clean)"), key=f"{key}_g", **S())
        with g2:
            m = st.columns(4)
            m[0].metric("Risk score", f"{risk['score']}/100"); m[1].metric("Dangerous sinks", len(rep["sinks"]))
            m[2].metric("Triage flags", len(rep["triage"]["flags"])); m[3].metric("Secrets / C2", f"{len(rep['indicators']['secrets'])} / {sum(u['c2_suspicion'] for u in rep['indicators']['urls'])}")
            st.markdown(f"**SHA-256** <span class='cg-hash'>{rep['hashes']['sha256']}</span><br>**MD5** <span class='cg-hash'>{rep['hashes']['md5']}</span> · "
                        f"**Size** {rep['size']:,} B · **Overall entropy** {rep['entropy_overall']}", unsafe_allow_html=True)
            if info.get("mitigations"):
                st.markdown(" ".join(badge(f"{k}: {'on' if v else 'OFF'}", "ok" if v else "warn") for k, v in info["mitigations"].items()), unsafe_allow_html=True)
        secs = info.get("sections") or []
        if secs:
            fig = go.Figure(go.Bar(x=[s["name"] or "(unnamed)" for s in secs], y=[s["entropy"] for s in secs],
                                   marker_color=["#ff4d6d" if s["entropy"] >= 7.2 else "#feca57" if s["entropy"] >= 6.5 else "#00d4aa" for s in secs]))
            fig.add_hline(y=7.2, line_dash="dash", line_color="#ff4d6d", annotation_text="packed / encrypted ≥ 7.2")
            fig.update_layout(title="Section entropy (bits/byte)", height=300, yaxis=dict(range=[0, 8]), **PLOT)
            st.plotly_chart(fig, key=f"{key}_ent", **S())
        if rep["triage"]["flags"]:
            st.markdown("**Triage flags**")
            st.dataframe(rep["triage"]["flags"], hide_index=True, **S())
        if rep["sinks"]:
            st.markdown("**Dangerous native sinks / APIs**")
            st.dataframe([{"severity": s["severity"], "symbol": s["symbol"], "library": s["library"], "CWE": s["cwe"], "why": s["why"], "fix": s["fix"]} for s in rep["sinks"]], hide_index=True, **S())
        if ind["urls"] or ind["secrets"] or ind["ips"] or ind["onion"]:
            st.markdown("**Indicators (URLs / C2 / secrets - secrets are masked)**")
            i1, i2 = st.columns(2)
            i1.dataframe([{"URL": u["url"], "C2 suspicion": "⚠️ " + ", ".join(u["reasons"]) if u["c2_suspicion"] else ", ".join(u["reasons"])} for u in ind["urls"]] or [{"URL": "-"}], hide_index=True, **S())
            i2.dataframe(ind["secrets"] or [{"type": "no secrets found"}], hide_index=True, **S())
            if ind["ips"] or ind["onion"]:
                st.caption("IPs: " + ", ".join(ind["ips"][:20]) + ("  ·  onion: " + ", ".join(ind["onion"]) if ind["onion"] else ""))
        if info["format"] == "PE" and info.get("imports"):
            with st.container(border=True):
                st.markdown(f"**Import table ({sum(len(v) for v in info['imports'].values())} functions)**")
                for dll, fns in info["imports"].items():
                    st.markdown(f"**{dll}** ({len(fns)}): `{', '.join(fns[:40])}{' …' if len(fns) > 40 else ''}`")
        if info["format"] == "ELF":
            with st.container(border=True):
                st.markdown("**Dynamic imports**")
                st.code(", ".join(info["imports"].get("(dynamic)", [])[:300]) or "none")
        if info["format"] == "PYC":
            if info.get("disassembly_available"):
                with st.container(border=True):
                    st.markdown(f"**Bytecode disassembly ({len(info['disassembly'])} instructions shown) · source file: {info.get('source_filename')}**")
                    st.code("\n".join(info["disassembly"][:600]), language="text")
                if info.get("py_calls"):
                    st.dataframe([{k: c[k] for k in ("severity", "name", "function", "line", "cwe", "why")} for c in info["py_calls"]], hide_index=True, **S())
            else:
                st.warning(info.get("disassembly_note", "Bytecode could not be disassembled."))
        st.download_button("⬇️ REA report (JSON)", json.dumps({k: v for k, v in rep.items() if k != "strings_sample"}, indent=2, default=str), f"{rep['file']}.rea.json", "application/json", key=f"{key}_dl")


def ai_badge(meta: dict, confidence: str | None = None) -> str:
    provider = (meta or {}).get("provider", "offline")
    txt = provider + (" / " + meta["model"] if meta.get("model") and meta["model"] != "template" else "")
    out = badge(txt, "info" if provider != "offline" else "warn")
    if confidence:
        out += " " + badge("confidence: " + confidence, "info")
    return out


def kev_table(matches: list[dict] | None) -> None:
    if not matches:
        return
    st.markdown("**🔥 Related CISA KEV entries (actively exploited in the wild)**")
    st.dataframe([{"CVE": m["cve_id"], "vendor": m["vendor"], "product": m["product"], "name": m["name"], "added": m["date_added"],
                   "ransomware": m["known_ransomware_use"]} for m in matches], hide_index=True, **S())


def render_frontend(res: dict, key: str) -> None:
    rep = res["report"]
    s = rep["summary"]
    st.markdown(f"### 🕸️ Frontend security scan: `{rep['file']}` &nbsp; {badge(', '.join(rep['framework_hints']) or 'JS/HTML', 'info')}", unsafe_allow_html=True)
    ai = res.get("ai")
    if ai:
        render_ai_dashboard(ai, headline=["diagnosis"], sections=[("🛠️ Changes made", "changes")],
                            severity_counts=s.get("by_severity"), key=key,
                            scanner_name="React/JS Auto-Healer", target=rep["file"])
        kev_table(ai.get("kev_matches") or rep.get("kev_matches"))
        if ai.get("patched_code"):
            with st.expander("AI-patched React/JS source", expanded=False):
                st.code(ai["patched_code"], language="jsx" if rep["file"].endswith((".jsx", ".tsx")) else "javascript")
            st.download_button("⬇️ Download AI-patched file", ai["patched_code"], "ai_patched_" + rep["file"].rsplit("/", 1)[-1], key=f"{key}_aifix", type="primary")

    with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
        m = st.columns(4)
        m[0].metric("Findings", s["total"])
        for i, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM"], 1):
            m[i].metric(sev.title(), s["by_severity"].get(sev, 0))
        if s["by_severity"]:
            labels = [x for x in SEV_ORDER if s["by_severity"].get(x)]
            st.plotly_chart(donut(labels, [s["by_severity"][x] for x in labels], "Findings by severity"), key=f"{key}_d", **S())
        st.dataframe([{"severity": f["severity"], "rule": f["rule_id"], "line": f["line"], "issue": f["title"], "CWE": f["cwe"], "evidence": f["snippet"], "fix": f["fix"]} for f in rep["findings"]] or [{"result": "no findings"}],
                     hide_index=True, **S())
        fx = res.get("autofix") or {}
        if fx.get("patched_code"):
            st.success("Safe rule-based auto-fix available: " + "; ".join(sorted(set(fx["applied"]))))
            st.download_button("⬇️ Rule-patched file", fx["patched_code"], "patched_" + rep["file"].rsplit("/", 1)[-1], key=f"{key}_fix")
    st.info("Frontend findings are review leads (pattern-based triage). The formal Z3 + sandbox verification applies to Python.")


SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def render_zip(rep: dict, key: str) -> None:
    t, sv = rep["totals"], rep["severity_totals"]
    st.markdown(f"### 🗂️ Project batch audit: `{rep['archive']}` &nbsp; {badge(str(rep['elapsed_s']) + ' s', 'info')}", unsafe_allow_html=True)
    ac = rep.get("ai_attack_chain")
    if ac:
        risk_kind = {"critical": "bad", "high": "bad", "medium": "warn", "low": "ok"}.get(ac.get("risk_level", "").lower(), "info")
        st.caption("🧩 AI Cross-File Attack-Chain & Architectural Remediation Report")
        render_ai_dashboard(ac, headline=["narrative"],
                            sections=[("⚔️ Attack chains across files", "attack_chains"),
                                     ("🏗️ Architectural remediation", "architectural_remediation")],
                            severity_counts=sv, key=key,
                            scanner_name="Project Audit (ZIP/Folder)", target=rep["archive"])
        st.markdown(badge('risk level: ' + ac.get('risk_level', '?'), risk_kind), unsafe_allow_html=True)
        kev_table(ac.get("kev_matches"))

    with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
        m = st.columns(5)
        m[0].metric("Files audited", len(rep["files"])); m[1].metric("Files with findings", rep["files_with_findings"])
        m[2].metric("Auto-patched", rep["patched_count"]); m[3].metric("Z3-verified patches", rep["verified_count"]); m[4].metric("Critical findings", sv["CRITICAL"])
        c1, c2 = st.columns(2)
        labels = [x for x in SEV_ORDER if sv[x]]
        if labels:
            c1.plotly_chart(donut(labels, [sv[x] for x in labels], "All findings by severity"), key=f"{key}_sv", **S())
        c2.plotly_chart(donut(list(t), list(t.values()), "File types", ["#00d4aa", "#54a0ff", "#ff9f43", "#feca57", "#a29bfe", "#8395a7"]), key=f"{key}_ft", **S())
        st.dataframe([{"file": f["file"], "type": f["kind"], "findings": f["findings"], "status": f["status"], "after patch": f.get("after"), "Z3 verdict": f.get("verdict", ""), "notes": f["notes"]} for f in rep["files"]],
                     hide_index=True, **S(), height=320)
        if rep.get("dependencies"):
            d = rep["dependencies"]
            if "error" in d:
                st.warning("Dependency scan: " + d["error"])
            else:
                st.markdown(f"**Dependencies:** {d['packages_scanned']} packages · {d['vulnerable_packages']} vulnerable · {d['total_vulnerabilities']} CVEs · 🔥 {d['actively_exploited']} actively exploited (CISA KEV)" + (" · offline cache" if d.get("offline") else ""))
                st.dataframe(d["top"], hide_index=True, **S())
        for sp in rep.get("api_specs", []):
            st.markdown(f"**API spec `{sp['file']}`:** " + (f"score {sp['score']} ({sp['grade']}) → {sp['score_after']} after hardening · {sp['findings']} findings" if "score" in sp else sp.get("error", "")))
        if rep["skipped"]:
            with st.container(border=True):
                st.markdown(f"**Skipped ({len(rep['skipped'])})**")
                st.dataframe(rep["skipped"], hide_index=True, **S())
        if rep.get("skip_counts"):
            st.caption("Skipped without reading: " + " · ".join(f"{v} {k.replace('skipped_', '')}" for k, v in rep["skip_counts"].items()) + f" · {rep.get('bytes_scanned', 0) / 1048576:.1f} MB read")
        if rep.get("truncated"):
            st.warning("Audit stopped early: " + rep["truncated"])
    import base64
    if rep.get("patched_zip_b64"):
        st.download_button("⬇️ Download patched project (.zip)", base64.b64decode(rep["patched_zip_b64"]), rep["patched_zip_name"], "application/zip", key=f"{key}_zip", type="primary")
    elif rep.get("patched_zip_id"):
        size_mb = rep.get("patched_zip_size", 0) / 1048576
        if size_mb <= 300:
            data = api_bytes("/api/download/" + rep["patched_zip_id"])
            if data:
                st.download_button(f"⬇️ Download patched {'files' if rep.get('patched_only') else 'project'} (.zip, {size_mb:.1f} MB)", data, rep["patched_zip_name"], "application/zip", key=f"{key}_zip", type="primary")
        st.caption(f"Saved on this PC at `{rep.get('patched_zip_path')}` ({size_mb:.1f} MB)")
    st.caption(rep["note"])


def render_upload_result(res: dict, key: str) -> None:
    kind = res["kind"]
    if kind == "python":
        s = res["sast"]["summary"]
        st.markdown(f"### 🐍 `{res['filename']}` → SAST + Z3 Formal Verifier")
        st.write(f"{s['total']} static findings. The full heal → Z3 proof → exploit sandbox pipeline result is shown below.")
    elif kind == "frontend":
        render_frontend(res, key)
    elif kind == "binary":
        render_binary(res["report"], key)
    elif kind == "zip":
        render_zip(res["report"], key)
    elif kind in ("requirements", "package_json"):
        st.info(f"`{res['filename']}` is a dependency manifest.")
        st.button("📦 Load into Dependency scanner (Tab 3)", key=f"{key}_ld", on_click=set_state,
                  kwargs={("req_input" if kind == "requirements" else "pkg_input"): res["text"], "osv": None})
    elif kind == "openapi":
        st.info(f"`{res['filename']}` looks like an OpenAPI spec.")
        st.button("🌐 Load into API auditor (Tab 2)", key=f"{key}_ls", on_click=set_state, kwargs={"spec_input": res["text"], "oa": None})


def render_site(a: dict, key: str) -> None:
    kind = "ok" if a["header_score"] >= 75 else "warn" if a["header_score"] >= 50 else "bad"
    st.markdown(f"### 🌍 {a['final_url']} &nbsp; {badge('HTTP ' + str(a['status']), 'info')} &nbsp; {badge('Headers grade ' + a['header_grade'], kind)}", unsafe_allow_html=True)
    ai = a.get("ai_threat_report")
    if ai:
        render_ai_dashboard(ai, headline=["summary"],
                            sections=[("💼 Business-logic risks", "business_logic_risks"),
                                     ("🛡️ Priority fixes", "priority_fixes")],
                            severity_counts=_sev_counts(a["header_checks"]), key=key,
                            scanner_name="Live Website Auditor", target=a["final_url"])
        if ai.get("attack_narrative"):
            with st.expander("⚔️ Attack-chain narrative (prose)"):
                st.markdown(ai["attack_narrative"])
        kev_table(a.get("kev_matches"))

    with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
        g1, g2 = st.columns([1, 2])
        g1.plotly_chart(gauge(a["header_score"], "Security-header score"), key=f"{key}_hg", **S())
        with g2:
            tls = a["tls"]
            if tls.get("valid_chain"):
                st.markdown(f"**TLS** {badge('valid certificate', 'ok')} {tls.get('protocol')} · {tls.get('cipher')}<br>Issuer: {tls.get('issuer')}<br>Expires: {str(tls.get('expires'))[:10]} ({tls.get('days_left')} days left)", unsafe_allow_html=True)
            else:
                st.markdown(f"**TLS** {badge('problem', 'bad')} {tls.get('error')}", unsafe_allow_html=True)
            for f in tls.get("findings", []):
                st.warning(f)
            if a["technologies"]:
                st.markdown("**Stack fingerprint:** " + " ".join(badge(t["technology"] + (" " + t["version"] if t.get("version") else ""), "info") for t in a["technologies"]), unsafe_allow_html=True)
            if a.get("title"):
                st.caption("Title: " + a["title"])
        st.markdown("**Security header & cookie checks**")
        st.dataframe([{"result": c["severity"], "check": c["title"], "detail": c["detail"], "recommended": c["fix"]} for c in a["header_checks"]], hide_index=True, **S(), height=330)
        if a.get("api_spec"):
            sp = a["api_spec"]
            st.success(f"📄 Exposed API specification found at `{sp['path']}` ({sp['bytes']:,} bytes) - audited below with the OWASP API auditor.")
            if a.get("openapi_report"):
                o = a["openapi_report"]
                st.markdown(f"**Remote API score:** {o['score']} ({o['grade']}) → {o['hardening']['score_after']} after hardening · {len(o['findings'])} findings")
        else:
            st.caption("No public OpenAPI/Swagger document found at the common paths (this is good for production).")
        arte = a.get("artifacts") or {}
        if arte.get("forms") or arte.get("discovered_endpoints"):
            with st.container(border=True):
                st.markdown(f"**🧷 Passively discovered artifacts: {len(arte.get('forms', []))} form(s), {len(arte.get('discovered_endpoints', []))} script endpoint(s)**")
                if arte.get("forms"):
                    st.markdown("**Forms**")
                    st.dataframe([{"method": f["method"], "action": f["action"] or "(same page)", "fields": ", ".join(i["name"] for i in f["inputs"])} for f in arte["forms"]],
                                 hide_index=True, **S())
                if arte.get("discovered_endpoints"):
                    st.markdown("**Script-referenced endpoints**")
                    st.dataframe([{"endpoint": e} for e in arte["discovered_endpoints"]], hide_index=True, **S())
    pb = a.get("manual_playbook")
    if pb:
        st.markdown("#### 🔴 Manual Pentest Verification Checklist")
        st.warning(pb["disclaimer"])
        for i, step in enumerate(pb["steps"], 1):
            with st.expander(f"{i}. [{step['category']}] {step['title']}"):
                st.code(step["curl"], language="bash")
                st.markdown(f"**Burp Suite:** {step['burp']}")
                st.caption("Look for: " + step["what_to_look_for"])
        st.download_button("⬇️ Download checklist (JSON)", json.dumps(pb, indent=2), "manual_pentest_checklist.json", key=f"{key}_pb")
    st.caption(a["disclaimer"])


# =========================================================================== TAB 1
with tab1:
    with st.container(border=True):
        st.markdown("#### 📤 Direct upload: code, binaries or a whole project")
        st.caption("`.py` → SAST + Z3 formal verifier · `.js/.jsx/.ts/.tsx/.html` → frontend XSS & secret scanner · `.exe/.dll/.so/.elf/.pyc` → Reverse-Engineering agent · "
                   "`.zip` → multi-file batch audit with patched download. **Up to 1GB per file**: archives are streamed to a secure temp file on disk and read member by member; "
                   "`node_modules`, `.git`, `venv`, `__pycache__` and media files are skipped.")
        up1 = st.file_uploader("Drop a file or project archive - 1GB per file", type=UPLOAD_TYPES, key="t1_up")
        prov_now = st.session_state.get("prov", "auto")

        def show_error(msg):
            st.error(msg)

        if up1 is not None and new_upload(up1, "t1_sig"):
            with st.spinner(f"Streaming {up1.name} to disk and analyzing …"):
                ok, res = api_stream(up1, up1.name, {"provider": prov_now})
            st.session_state["up_res"] = res if ok else None
            if not ok:
                show_error(res)
            elif res["kind"] == "python":
                set_state(code_input=res["code"], fname=up1.name, sast=res["sast"], hv=None, seal=None)
                with st.spinner("Python file: healing → Z3 proofs → exploit sandbox …"):
                    ok2, hv_res = api("/api/heal-verify", {"code": res["code"], "filename": up1.name, "provider": prov_now, "max_iterations": 3})
                st.session_state["hv"] = hv_res if ok2 else None
                if not ok2:
                    show_error(f"Healing failed: {hv_res}")
        demo = st.session_state.pop("pending_demo", None)
        if demo:
            fname_d = {"react": "vulnerable_react.jsx", "pyc": "vulnerable_compiled.pyc", "zip": "vulnerable_fullstack_project.zip"}[demo]
            try:
                from backend.demo_assets import ensure_demo_assets, pyc_matches_interpreter
                ensure_demo_assets()
            except Exception:
                pass
            with st.spinner(f"Running demo sample {fname_d} …"):
                try:
                    with open(SAMPLES / fname_d, "rb") as fh:
                        ok, res = api_stream(fh, fname_d, {"provider": prov_now})
                except OSError as exc:
                    ok, res = False, f"demo sample missing: {exc}"
            st.session_state["up_res"] = res if ok else None
            st.session_state["t1_sig"] = None
            if not ok:
                show_error(res)
        fcol1, fcol2 = st.columns([5, 1])
        folder = fcol1.text_input("📁 Scan Local Folder Path (multi-GB projects, audited directly from disk - nothing is uploaded or modified)", key="folder_path",
                                  placeholder=r"D:\MyWebsite")
        if fcol2.button("📁 Audit folder", **S(), disabled=len(folder.strip()) < 3):
            with st.spinner("Walking the folder and auditing relevant files (node_modules / .git / media are skipped) …"):
                ok, res = api("/api/audit/local-folder", {"path": folder.strip()}, timeout=3600)
            st.session_state["up_res"] = {"kind": "zip", "filename": folder.strip(), "report": res} if ok else None
            if not ok:
                show_error(res)
        if st.session_state.get("up_res"):
            render_upload_result(st.session_state["up_res"], "t1")
    c1, c2 = st.columns([3, 1])
    with c2:
        filename = st.text_input("File name", key="fname")
        provider = st.selectbox("Healing engine", ["auto", "gemini", "groq", "offline"], key="prov", help="auto = Gemini → Groq → offline rule engine")
        iters = st.slider("Max self-correction iterations", 1, 3, 3)
    with c1:
        st.text_area("Python source to audit and heal", key="code_input", height=330, placeholder="Paste code here or click a demo sample in the sidebar…")
    b1, b2, _ = st.columns([1, 1.4, 3])
    code = st.session_state["code_input"]
    if b1.button("🔍 Scan only", **S(), disabled=not code.strip()):
        with st.spinner("Static analysis…"):
            ok, res = api("/api/scan/sast", {"code": code, "filename": filename})
        st.session_state["sast"] = res if ok else None
        if not ok:
            st.error(res)
    if b2.button("🛠️ Heal & Formally Verify", type="primary", **S(), disabled=not code.strip()):
        with st.spinner("Healing → Z3 proofs → exploit sandbox (this takes a few seconds)…"):
            ok, res = api("/api/heal-verify", {"code": code, "filename": filename, "provider": provider, "max_iterations": iters})
        st.session_state["hv"] = res if ok else None
        st.session_state["seal"] = None
        if not ok:
            st.error(f"Healing failed: {res}")

    sast = st.session_state["sast"]
    if sast:
        st.subheader("Static analysis findings")
        s = sast["summary"]
        m = st.columns(4)
        m[0].metric("Findings", s["total"]); m[1].metric("High/critical", s["by_level"]["error"])
        m[2].metric("Warnings", s["by_level"]["warning"]); m[3].metric("Suppressed", s["suppressed"])
        if s["by_rule"]:
            fig = go.Figure(go.Bar(x=list(s["by_rule"].values()), y=list(s["by_rule"].keys()), orientation="h", marker_color="#00d4aa"))
            fig.update_layout(height=60 + 34 * len(s["by_rule"]), title="Findings by rule", **PLOT)
            st.plotly_chart(fig, **S())
        st.dataframe([{"rule": f["rule_id"], "line": f["line"], "level": f["level"], "CWE": f["cwe"], "message": f["message"]} for f in sast["findings"]],
                     **S(), hide_index=True)
        st.download_button("⬇️ Download SARIF 2.1.0", json.dumps(sast["sarif"], indent=2), "cyberguard.sarif", "application/json")

    hv = st.session_state["hv"]
    if hv:
        cert, heal, base = hv["certificate"], hv["healing"], hv["baseline"]
        verdict = cert["verdict"]
        kind = {"VERIFIED": "ok", "PARTIALLY_VERIFIED": "warn", "FAILED": "bad"}[verdict]
        st.divider()
        st.markdown(f"### Verification verdict &nbsp; {badge(verdict, kind)}", unsafe_allow_html=True)
        a = cert["sandbox"]["after"]

        render_ai_dashboard(heal, headline=["vulnerability_analysis"], key="healer",
                           scanner_name="Python & Z3 Self-Healer", target=st.session_state.get("fname", ""))
        with st.expander("🛡️ Security explanation"):
            st.markdown(heal["security_explanation"])
        with st.expander("📝 Diff summary"):
            st.markdown(heal["diff_summary"])

        with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
            m = st.columns(4)
            m[0].metric("SAST findings", f"{base['sast_findings']} → {cert['sast']['findings_after']}")
            m[1].metric("Z3 refuted invariants", f"{cert['z3']['baseline_refuted']} → {cert['z3']['refuted']}")
            m[2].metric("Exploits reaching sinks", f"{base['exploits_succeeded']} → {a.get('exploits_succeeded')}")
            m[3].metric("Z3 proved", f"{cert['z3']['proved']} / {cert['z3']['total']}")
            fig = go.Figure()
            cats = ["SAST findings", "Z3 refuted", "Exploits succeeded"]
            fig.add_bar(name="Before", x=cats, y=[base["sast_findings"], cert["z3"]["baseline_refuted"], base["exploits_succeeded"] or 0], marker_color="#ff4d6d")
            fig.add_bar(name="After", x=cats, y=[cert["sast"]["findings_after"], cert["z3"]["refuted"], a.get("exploits_succeeded") or 0], marker_color="#3ef0b5")
            fig.update_layout(barmode="group", height=280, title="Before vs after the autonomous fix", **PLOT)
            st.plotly_chart(fig, **S())

            st.markdown("#### Side-by-side diff")
            render_html(side_by_side(code, heal["patched_code"]), 520)
            d1, d2, d3 = st.columns(3)
            d1.download_button("⬇️ Patched code", heal["patched_code"], filename.replace(".py", "") + "_patched.py", **S())
            d2.download_button("⬇️ Unified diff", heal["unified_diff"], "patch.diff", **S())
            d3.download_button("⬇️ Certificate JSON", json.dumps(cert, indent=2), f"{cert['certificate_id']}.json", "application/json", **S())

            st.markdown("#### 🧮 Z3 proof certificate")
            st.markdown(f"""<div class="cg-card"><b>Certificate</b> {cert['certificate_id']} &nbsp; {badge(verdict, kind)} &nbsp; {badge('engine: ' + heal['meta']['provider'] + ' / ' + heal['meta']['model'], 'info')}<br>
<span style="color:#9fb0d0">Solver:</span> {cert['z3']['solver']} &nbsp;|&nbsp; <span style="color:#9fb0d0">Issued:</span> {cert['issued_at']}<br>
<span style="color:#9fb0d0">Original SHA-256:</span> <span class="cg-hash">{cert['original_sha256']}</span><br>
<span style="color:#9fb0d0">Patched SHA-256:</span> <span class="cg-hash">{cert['patched_sha256']}</span><br>
<span style="color:#9fb0d0">Certificate SHA-256 seal:</span> <span class="cg-hash">{cert['certificate_hash']}</span></div>""", unsafe_allow_html=True)
            sc1, sc2 = st.columns([1, 4])
            if sc1.button("✅ Verify seal"):
                ok, res = api("/api/verify/check-certificate", {"certificate": cert})
                st.session_state["seal"] = res.get("valid") if ok else None
            if st.session_state["seal"] is not None:
                sc2.markdown(badge("SEAL VALID - certificate untampered", "ok") if st.session_state["seal"] else badge("SEAL BROKEN - certificate was modified", "bad"), unsafe_allow_html=True)
            st.dataframe([{"id": o["id"], "status": o["status"], "kind": o["kind"], "line": o["line"], "function": o["function"], "invariant": o["property"],
                           "Z3": o["z3_result"]} for o in cert["z3"]["obligations"]], **S(), hide_index=True, height=300)
            with st.container(border=True):
                st.markdown("**Exploit evidence (before the patch)**")
                before = cert["sandbox"]["before"]
                st.write(f"{before.get('exploits_succeeded')} of {before.get('exploit_attempts')} exploit attempts reached a dangerous sink in the original code; "
                         f"authentication bypasses: {len(before.get('auth_bypasses') or [])}.")
                st.dataframe([{"target": d["target"], "class": d["evidence"][0]["class"], "sink data": d["evidence"][0]["sink_data"]}
                              for d in before.get("exploit_details") or []], **S(), hide_index=True)
            with st.container(border=True):
                st.markdown("**Self-correction iterations**")
                st.dataframe(hv["iterations"], **S(), hide_index=True)
            with st.container(border=True):
                st.markdown("**Limitations stated in the certificate**")
                for x in cert["limitations"]:
                    st.markdown(f"- {x}")

# =========================================================================== TAB 2
with tab2:
    st.markdown("Audit an **openapi.json / swagger.yaml** against the **OWASP API Security Top 10 (2023)**: BOLA/IDOR, broken auth, excessive data exposure, rate limiting and more.")
    with st.container(border=True):
        st.markdown("#### 🌍 Live website or GitHub auditor")
        st.caption("Paste `https://your-site.com` for a passive header / TLS / stack / API-spec check, or a `https://github.com/...` file, raw or repository URL to audit remote code or specs. Only audit systems you own or are authorised to test.")
        recon_mode = st.radio("Mode", ["🟢 Passive Recon", "🔴 Active Red-Team Playbook"], key="recon_mode", horizontal=True, label_visibility="collapsed")
        is_active = recon_mode.startswith("🔴")
        authorized = True
        if is_active:
            st.error("🔴 **Active Red-Team Playbook** generates a manual, read-only testing checklist (curl + Burp Suite steps) tailored to this site's "
                     "discovered forms and endpoints. **No payload is ever sent automatically** - every command is for you to run yourself.")
            authorized = st.checkbox("I confirm I have authorization to test this target (I own it, or have explicit written permission to test it).", key="legal_ack")
        st.button("🧪 Load Live API Demo URL", key="demo_url", on_click=set_state,
                  kwargs={"target_url": "https://petstore3.swagger.io/api/v3/openapi.json", "pending_url": True})
        u1, u2 = st.columns([5, 1])
        target = u1.text_input("URL", key="target_url", placeholder="https://example.com   or   https://github.com/owner/repo", label_visibility="collapsed")
        go_url = u2.button("🔎 Audit URL", type="primary", **S(), disabled=not (target or "").strip().startswith(("http://", "https://")) or (is_active and not authorized))
        if go_url or st.session_state.pop("pending_url", False):
            target = st.session_state.get("target_url", target)
            is_gh = "github" in target.split("/")[2].lower() if target.count("/") >= 2 else False
            with st.spinner("Fetching and auditing …" if not is_active else "Fetching, auditing and building the manual checklist …"):
                ok, res = api("/api/audit/github" if is_gh else "/api/audit/url",
                              {"url": target.strip()} if is_gh else {"url": target.strip(), "mode": "playbook" if is_active else "passive", "authorized": authorized},
                              timeout=300)
            st.session_state["url_res"] = {"gh": is_gh, "data": res} if ok else None
            st.session_state["url_err"] = None if ok else res
            if ok and not is_gh and res.get("api_spec"):
                # load the discovered spec into the auditor below (set before its widget is created)
                st.session_state["spec_input"] = res["api_spec"].get("text", "")
                st.session_state["oa"] = res.get("openapi_report")
        if st.session_state.get("url_err"):
            st.error(st.session_state["url_err"])
        ur = st.session_state.get("url_res")
        if ur:
            if ur["gh"]:
                st.caption("Source: " + ur["data"].get("source_url", ""))
                render_upload_result(ur["data"], "gh")
                if ur["data"]["kind"] == "python":
                    st.button("🛠️ Send to Self-Healer (Tab 1)", key="gh_send", on_click=set_state, kwargs={"code_input": ur["data"]["code"], "fname": ur["data"]["filename"], "hv": None, "sast": ur["data"]["sast"]})
            else:
                render_site(ur["data"], "site")
    up = st.file_uploader("Upload openapi.json / swagger.yaml", type=["json", "yaml", "yml"], key="t2_up")
    if up is not None and new_upload(up, "t2_sig"):
        st.session_state["spec_input"] = up.getvalue().decode("utf-8", "replace")
    st.text_area("Specification (YAML or JSON)", key="spec_input", height=260, placeholder="Paste a spec or click 'Vulnerable OpenAPI spec' in the sidebar…")
    if st.button("🌐 Audit & auto-harden API", type="primary", disabled=not st.session_state["spec_input"].strip()):
        with st.spinner("Auditing…"):
            ok, res = api("/api/scan/openapi", {"spec_text": st.session_state["spec_input"], "provider": st.session_state.get("prov", "auto")})
        st.session_state["oa"] = res if ok else None
        if not ok:
            st.error(res)
    oa = st.session_state["oa"]
    if oa:
        h = oa["hardening"]
        st.markdown(f"### {oa['title']} &nbsp; {badge(f'Grade {oa['grade']} → {h['grade_after']}', 'ok' if h['score_after'] >= 80 else 'warn')}", unsafe_allow_html=True)
        ai = oa.get("ai_threat_report")
        if ai:
            render_ai_dashboard(ai, headline=["summary"],
                                sections=[("💼 Business-logic risks", "business_logic_risks"),
                                         ("🛡️ Priority fixes", "priority_fixes")],
                                severity_counts=oa["summary"]["by_severity"], key="openapi",
                                scanner_name="OpenAPI Auditor", target=oa.get("title", ""))
            if ai.get("attack_narrative"):
                with st.expander("⚔️ Attack-chain narrative (prose)"):
                    st.markdown(ai["attack_narrative"])
            kev_table(oa.get("kev_matches"))

        with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
            g1, g2, g3 = st.columns([1, 1, 1.2])
            g1.plotly_chart(gauge(oa["score"], "Security score (current)"), **S())
            g2.plotly_chart(gauge(h["score_after"], "After auto-hardening", oa["score"]), **S())
            sev = oa["summary"]["by_severity"]
            g3.plotly_chart(donut(list(sev), list(sev.values()), "Findings by severity"), **S())
            cats = list(oa["category_scores"])
            short = [c.split(" ")[0].replace(":2023", "") for c in cats]
            radar = go.Figure()
            radar.add_trace(go.Scatterpolar(r=[oa["category_scores"][c] for c in cats] + [oa["category_scores"][cats[0]]], theta=short + [short[0]], fill="toself", name="Current", line_color="#ff4d6d"))
            radar.add_trace(go.Scatterpolar(r=[h["category_scores_after"][c] for c in cats] + [h["category_scores_after"][cats[0]]], theta=short + [short[0]], fill="toself", name="Hardened", line_color="#3ef0b5"))
            radar.update_layout(height=380, title="OWASP API category scores (100 = safe)", polar=dict(radialaxis=dict(range=[0, 100], gridcolor="#2b3a67"), bgcolor="rgba(0,0,0,0)"), **PLOT)
            st.plotly_chart(radar, **S())
            sev_f = st.multiselect("Filter severity", ["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
            rows = [{"severity": f["severity"], "OWASP": f["category"].split(" ")[0], "title": f["title"], "operation": f"{f['method']} {f['path']}".strip(),
                     "evidence": f["evidence"][:60], "how to fix": f["fix"]} for f in oa["findings"] if f["severity"] in sev_f]
            st.dataframe(rows, **S(), hide_index=True, height=360)
            st.markdown(f"#### 🔧 Automatic fixes applied ({len(h['actions'])})")
            for a in h["actions"]:
                st.markdown(f"- {a}")
            if h["remaining"]:
                st.info("Remaining items need server-side code or design decisions: " + ", ".join(sorted({r['id'] for r in h['remaining']})))
            cc1, cc2 = st.columns(2)
            cc1.download_button("⬇️ Hardened spec (YAML)", h["fixed_spec_yaml"], "openapi.hardened.yaml", **S())
            cc2.download_button("⬇️ Audit report (JSON)", json.dumps({k: v for k, v in oa.items() if k != "hardening"}, indent=2), "api_audit.json", **S())
            with st.container(border=True):
                st.markdown("**Hardened specification (YAML)**")
                st.code(h["fixed_spec_yaml"], language="yaml")

# =========================================================================== TAB 3
with tab3:
    st.markdown("Scan **requirements.txt** (PyPI) and **package.json** (npm) with the live **OSV.dev** API, then see which CVEs are **actively exploited** according to **CISA KEV**.")
    ups = st.file_uploader("📤 Upload requirements.txt and/or package.json (both at once is fine)", type=["txt", "json"], accept_multiple_files=True, key="t3_up")
    if ups:
        sig = "|".join(f"{u.name}:{u.size}" for u in ups)
        if st.session_state.get("t3_sig") != sig:
            st.session_state["t3_sig"] = sig
            for u in ups:
                text = u.getvalue().decode("utf-8", "replace")
                if u.name.lower().endswith(".json") or text.lstrip().startswith("{"):
                    st.session_state["pkg_input"] = text
                else:
                    st.session_state["req_input"] = text
            with st.spinner("Querying OSV.dev and CISA KEV …"):
                ok, res = api("/api/scan/osv", {"requirements_text": st.session_state["req_input"] or None, "package_json_text": st.session_state["pkg_input"] or None,
                                               "provider": st.session_state.get("prov", "auto")})
            st.session_state["osv"] = res if ok else None
            if not ok:
                st.error(res)
    l, r = st.columns(2)
    with l:
        st.text_area("requirements.txt", key="req_input", height=210, placeholder="flask==0.12.2\nrequests==2.19.1 …")
    with r:
        st.text_area("package.json (optional)", key="pkg_input", height=210, placeholder='{"dependencies": {"lodash": "4.17.15"}}')
    if st.button("📦 Scan dependencies", type="primary", disabled=not (st.session_state["req_input"].strip() or st.session_state["pkg_input"].strip())):
        with st.spinner("Querying OSV.dev and CISA KEV…"):
            ok, res = api("/api/scan/osv", {"requirements_text": st.session_state["req_input"] or None, "package_json_text": st.session_state["pkg_input"] or None,
                                           "provider": st.session_state.get("prov", "auto")})
        st.session_state["osv"] = res if ok else None
        if not ok:
            st.error(res)
    osv = st.session_state["osv"]
    if osv:
        if osv.get("offline"):
            st.warning(f"OSV.dev unreachable - showing the last real data from the local cache. ({osv['source']})")
        else:
            st.caption(osv["source"])
        sc = osv["severity_counts"]
        radar_info = osv.get("threat_radar", {})
        brief = osv.get("ai_exploitability_brief")
        if brief:
            st.caption("🤖 AI Exploitability & Upgrade Priority Brief")
            render_ai_dashboard(brief, headline=["summary"],
                                sections=[("📈 Priority order (most urgent first)", "priority_order"),
                                         ("💻 Safe upgrade plan", "upgrade_plan")],
                                severity_counts=sc, key="osv", scanner_name="Dependencies / OSV Radar")
            if brief.get("impact_analysis"):
                with st.expander("💥 Realistic impact analysis"):
                    for x in brief["impact_analysis"]:
                        st.markdown(f"- {x}")

        with st.expander("📋 Raw Technical Telemetry & Rule Checks"):
            m = st.columns(5)
            m[0].metric("Packages scanned", osv["packages_scanned"]); m[1].metric("Vulnerable packages", osv["vulnerable_packages"])
            m[2].metric("Total vulnerabilities", osv["total_vulnerabilities"]); m[3].metric("Critical", sc["CRITICAL"])
            m[4].metric("🔥 Actively exploited (KEV)", radar_info.get("actively_exploited", 0))
            c1, c2 = st.columns(2)
            labels = [s for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] if sc[s]]
            c1.plotly_chart(donut(labels, [sc[s] for s in labels], "Vulnerabilities by severity"), **S())
            top = [r for r in osv["results"] if r["vulnerable"]][:12]
            fig = go.Figure()
            for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
                fig.add_bar(name=sev, y=[f"{p['name']}=={p['version']}" for p in top], x=[sum(1 for v in p["vulnerabilities"] if v["severity"] == sev) for p in top],
                            orientation="h", marker_color=SEV_COLORS[sev])
            fig.update_layout(barmode="stack", height=300, title="Most vulnerable packages", yaxis=dict(autorange="reversed"), **PLOT)
            c2.plotly_chart(fig, **S())
            st.dataframe([{"package": p["name"], "version": p["version"], "ecosystem": p["ecosystem"], "max severity": p["max_severity"],
                           "# vulns": len(p["vulnerabilities"]), "upgrade to (≥)": p["minimum_safe_version"]} for p in osv["results"]],
                         **S(), hide_index=True)
            pick = st.selectbox("Inspect package", [f"{p['name']}=={p['version']}" for p in osv["results"] if p["vulnerable"]] or ["-"])
            for p in osv["results"]:
                if f"{p['name']}=={p['version']}" == pick:
                    st.dataframe([{"id": v["id"], "CVE": ", ".join(v["cve_ids"]), "CVSS": v["cvss_score"], "severity": v["severity"], "fix": v["recommended_fix"],
                                   "summary": v["summary"][:110]} for v in p["vulnerabilities"]], **S(), hide_index=True)
            if osv["skipped"]:
                with st.container(border=True):
                    st.markdown(f"**Skipped entries ({len(osv['skipped'])})**")
                    st.dataframe(osv["skipped"], **S(), hide_index=True)
            st.markdown("### 🔥 Live CISA KEV Threat Radar - actively exploited in your dependencies")
            if radar_info.get("matches"):
                st.error(f"{radar_info['actively_exploited']} vulnerabilities in your dependency tree are in CISA's Known Exploited Vulnerabilities catalog - patch first!")
                st.dataframe([{"package": f"{x['package']}=={x['version']}", "CVE": x["cve_id"], "KEV name": x["name"], "added to KEV": x["date_added"],
                               "ransomware": x["known_ransomware_use"], "upgrade to": x["recommended_fix"]} for x in radar_info["matches"]], **S(), hide_index=True)
            else:
                st.success(f"None of the {radar_info.get('checked_cves', 0)} CVEs found in these dependencies is currently in the CISA KEV catalog (catalog {radar_info.get('catalog_version')}).")

    st.divider()
    st.markdown("### 📡 Threat intelligence store (ChromaDB · CISA KEV)")
    ok, intel = api("/api/threat-intel/stats", method="GET", timeout=60)
    if ok and isinstance(intel, dict):
        src_kind = {"live": "ok", "cache": "warn", "bundled": "info"}.get(intel["source"], "info")
        st.markdown(f"Data source: {badge(intel['source'].upper(), src_kind)} &nbsp; catalog `{intel['catalog_version']}` &nbsp; fetched `{str(intel['fetched_at'])[:19]}` "
                    + (f"&nbsp; <span style='color:#ffd866'>(live download failed → using stored data)</span>" if intel.get("last_error") else ""), unsafe_allow_html=True)
        k = st.columns(3)
        k[0].metric("Known exploited CVEs", intel["count"]); k[1].metric("Ransomware-linked", intel["ransomware_linked"])
        if k[2].button("🔄 Refresh from CISA now"):
            with st.spinner("Contacting cisa.gov…"):
                ok2, res = api("/api/threat-intel/refresh")
            st.success(f"Source used: {res.get('source')} ({res.get('count')} entries)") if ok2 else st.error(res)
        t1, t2 = st.columns(2)
        vend = intel["top_vendors"]
        f1 = go.Figure(go.Bar(x=[v[1] for v in vend], y=[v[0] for v in vend], orientation="h", marker_color="#00d4aa"))
        f1.update_layout(title="Top vendors in KEV", height=320, yaxis=dict(autorange="reversed"), **PLOT)
        t1.plotly_chart(f1, **S())
        yrs = intel["added_per_year"]
        f2 = go.Figure(go.Scatter(x=[y[0] for y in yrs], y=[y[1] for y in yrs], mode="lines+markers", line=dict(color="#ff9f43", width=3), fill="tozeroy"))
        f2.update_layout(title="CVEs added to KEV per year", height=320, **PLOT)
        t2.plotly_chart(f2, **S())
        q = st.text_input("🔎 Search the KEV knowledge base (e.g. 'log4j remote code execution', 'Exchange', 'path traversal VPN')")
        if q:
            ok3, res = api("/api/threat-intel/search", {"query": q, "limit": 6})
            if ok3:
                st.dataframe([{"CVE": x["cve_id"], "vendor": x["vendor"], "product": x["product"], "name": x["name"], "added": x["date_added"],
                               "ransomware": x["known_ransomware_use"], "relevance": x["relevance"]} for x in res["results"]], **S(), hide_index=True)
        with st.expander("Most recently added exploited vulnerabilities"):
            st.dataframe([{"CVE": x["cve_id"], "vendor": x["vendor"], "product": x["product"], "added": x["date_added"], "name": x["name"]} for x in intel["recent"]],
                         **S(), hide_index=True)

# =========================================================================== TAB 5 (Live Sentinel & Continuous Monitor)
with tab5:
    st.markdown("## 🛡️ Live Sentinel & Continuous Monitor")
    st.caption("Continuous site/host watchlist · automatic CISA KEV exposure matching · AI suspicious-activity alerting")

    ok_t, tdata = api("/api/sentinel/targets", method="GET", timeout=30)
    targets = tdata.get("targets", []) if ok_t and isinstance(tdata, dict) else []
    bg_running = tdata.get("background_loop_running", False) if ok_t and isinstance(tdata, dict) else False

    st.markdown("### 📋 Watchlist Manager")
    with st.form("sentinel_add_target_form", clear_on_submit=True):
        fc1, fc2, fc3 = st.columns([2, 1, 1])
        new_kind = fc1.selectbox("Target type", ["website", "folder"],
                                 format_func=lambda k: "🌐 Website / Hosting URL" if k == "website" else "📁 Local / Hosting Project Folder")
        new_value = fc1.text_input("URL or absolute folder path", placeholder=r"https://example.com   or   D:\MyWebsite")
        new_label = fc2.text_input("Label (optional)")
        new_interval = fc3.number_input("Check interval (seconds)", min_value=30, max_value=86400, value=300, step=30)
        if st.form_submit_button("➕ Add to Watchlist", type="primary") and new_value.strip():
            ok_add, res_add = api("/api/sentinel/targets", {"kind": new_kind, "value": new_value.strip(),
                                                             "label": (new_label.strip() or None), "interval_seconds": int(new_interval)})
            if ok_add:
                st.success(f"Added **{res_add.get('label')}** to the watchlist.")
                st.rerun()
            else:
                st.error(res_add)

    if targets:
        for t in targets:
            with st.container(border=True):
                rc = st.columns([3, 1, 1, 1, 1])
                icon = "🌐" if t["kind"] == "website" else "📁"
                rc[0].markdown(f"**{icon} {t['label']}**  \n`{t['value']}`")
                rc[1].markdown(f"Interval: {t['interval_seconds']}s")
                rc[2].markdown("Last check: " + (t["last_checked"][:19].replace("T", " ") if t.get("last_checked") else "never"))
                status_kind = "ok" if t.get("last_status") == "ok" else ("warn" if t.get("last_status") else "info")
                rc[3].markdown(badge(t.get("last_status") or "pending", status_kind), unsafe_allow_html=True)
                if rc[4].button("🗑️ Remove", key=f"sentinel_rm_{t['id']}"):
                    api(f"/api/sentinel/targets/{t['id']}", method="DELETE")
                    st.rerun()
    else:
        st.info("No targets on the watchlist yet. Add a website URL or a local hosting/project folder above to start continuous monitoring.")

    st.caption("🟢 Background monitor loop: running" if bg_running else
              "⚪ Background monitor loop: off — set `SENTINEL_BACKGROUND_LOOP=1` (and optionally `SENTINEL_SWEEP_INTERVAL_SECONDS`) in `.env` for automatic periodic sweeps.")

    if st.button("⚡ Run Sentinel Sweep Now", type="primary", **S(), disabled=not targets):
        with st.spinner("Sweeping all watchlist targets — heartbeat/FIM checks + live CISA KEV cross-reference…"):
            ok_sw, res_sw = api("/api/sentinel/check-now", {"provider": st.session_state.get("prov", "auto")}, timeout=180)
        if ok_sw:
            st.success(f"Swept {res_sw['targets_checked']} target(s) · {len(res_sw['alerts_created'])} new alert(s) raised.")
            st.rerun()
        else:
            st.error(res_sw)

    st.divider()
    st.markdown("### 🔎 Suspicious Activity & Log Feed")
    lc1, lc2 = st.columns([3, 1])
    with lc1:
        log_file = st.file_uploader("Upload an access/server log (.log/.txt)", type=["log", "txt"], key="sentinel_log_upload")
    with lc2:
        st.write("")
        st.write("")
        if st.button("🧪 Simulate Suspicious Attack Burst", **S()):
            from backend.sentinel_monitor import generate_demo_attack_log
            st.session_state["sentinel_log_text"] = generate_demo_attack_log()
    st.session_state.setdefault("sentinel_log_text", "")
    log_text = st.text_area("…or paste raw log lines here", height=180, key="sentinel_log_text")
    if log_file is not None:
        log_text = log_file.getvalue().decode("utf-8", "replace")
    if st.button("🔬 Analyze Log Feed", type="primary", **S(), disabled=not (log_text or "").strip()):
        with st.spinner("Scanning for brute-force logins, path-traversal/.env probing, SQLi/XSS payloads and IP request spikes…"):
            ok_log, res_log = api("/api/sentinel/analyze-logs", {"log_text": log_text, "target_label": "Pasted/uploaded log",
                                                                  "provider": st.session_state.get("prov", "auto")}, timeout=120)
        if ok_log:
            st.session_state["sentinel_log_result"] = res_log
        else:
            st.error(res_log)

    log_result = st.session_state.get("sentinel_log_result")
    if log_result:
        st.markdown(f"**{log_result['lines_analyzed']} line(s) analyzed · {log_result['unique_ips']} unique IP(s)**")
        if log_result["anomalies"]:
            st.dataframe([{"type": a["type"], "severity": a["severity"], "detail": a["detail"]} for a in log_result["anomalies"]], **S(), hide_index=True)
            if log_result.get("alert"):
                st.success("An AI Incident Alert was created for this log slice — see the Alert Center below.")
        else:
            st.success("No suspicious patterns detected in this log slice.")

    st.divider()
    st.markdown("### 🚨 Alert Center")
    ok_al, adata = api("/api/sentinel/alerts?limit=50", method="GET", timeout=30)
    alerts = adata.get("alerts", []) if ok_al and isinstance(adata, dict) else []
    if alerts:
        unack = sum(1 for a in alerts if not a["acknowledged"])
        m = st.columns(4)
        m[0].metric("Total alerts", len(alerts)); m[1].metric("Unacknowledged", unack)
        m[2].metric("Critical", sum(1 for a in alerts if a["severity"] == "CRITICAL")); m[3].metric("High", sum(1 for a in alerts if a["severity"] == "HIGH"))
        st.dataframe([{"when": a["created_at"][:19].replace("T", " "), "target": a.get("target_label") or "-", "trigger": a["trigger_type"],
                      "severity": a["severity"], "acknowledged": "✅" if a["acknowledged"] else "❌"} for a in alerts], **S(), hide_index=True)
        opts = [f"{a['created_at'][:19].replace('T', ' ')} · {a['severity']} · {a['trigger_type']} · {a.get('target_label') or '-'}" for a in alerts]
        sel_i = st.selectbox("🔍 Inspect incident", range(len(alerts)), format_func=lambda i: opts[i])
        sel = alerts[sel_i]
        hc1, hc2 = st.columns([5, 1])
        hc1.markdown(badge(f"{sel['severity']} · {sel['trigger_type']}", SEV_BADGE.get(sel["severity"], "info")), unsafe_allow_html=True)
        if not sel["acknowledged"] and hc2.button("✅ Acknowledge", key=f"sentinel_ack_{sel['id']}"):
            api(f"/api/sentinel/alerts/{sel['id']}/ack", method="POST")
            st.rerun()
        with st.expander("📋 Raw anomaly telemetry"):
            st.dataframe([{"type": a.get("type"), "severity": a.get("severity"), "detail": a.get("detail")} for a in sel.get("anomalies", [])],
                         **S(), hide_index=True)
        render_ai_dashboard(sel["report"], headline=["summary"], sections=[("💼 Business-logic risks", "business_logic_risks"), ("🛡️ Priority fixes", "priority_fixes")],
                            severity_counts=_sev_counts(sel.get("anomalies", [])), key=f"sentinel-{sel['id']}",
                            scanner_name="Live Sentinel Incident", target=sel.get("target_label") or "")
    else:
        st.info("No incidents recorded yet. Run a Sentinel sweep or analyze a log feed above to generate the first alert.")

# =========================================================================== TAB 4
with tab4:
    st.markdown("## 📚 System Architecture & Academic Defense Guide")
    st.graphviz_chart(ARCH_DOT, **S())
    lang = st.radio("Language / اللغة", ["English", "العربية", "Both / كلاهما"], horizontal=True)
    order = ["summary", "problem", "layers", "flow", "formal", "example", "eval", "design", "limits", "future", "qa", "glossary"]
    if lang in ("English", "Both / كلاهما"):
        if lang != "English":
            st.markdown("# 🇬🇧 English")
        for k in order:
            with st.expander(EN[k].strip().splitlines()[0].lstrip("# ").strip(), expanded=(k == "summary")):
                st.markdown(EN[k])
    if lang in ("العربية", "Both / كلاهما"):
        if lang != "العربية":
            st.markdown("# 🇸🇦 العربية")
        for k in order:
            with st.expander(AR[k].strip().splitlines()[0].lstrip("# ").strip(), expanded=(k == "summary")):
                st.markdown(f'<div class="rtl">\n\n{AR[k]}\n\n</div>', unsafe_allow_html=True)
