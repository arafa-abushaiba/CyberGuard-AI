"""
Multi-LLM self-healing engine.

Routing chain:   Gemini 2.5 Flash  ->  Groq llama-3.3-70b-versatile  ->  offline rule engine.
A provider is skipped automatically when its key is missing/invalid, it is rate-limited,
its model is retired, the call fails, or the model returns unusable output.  The final
link (deterministic AST rewrite engine) needs neither keys nor internet, so a patch is
always produced - e.g. during a live demo without connectivity.

Every patch is verified locally before it is returned:
  * Python syntax check (ast.parse)
  * re-scan with the SAST engine to confirm the targeted findings are gone
  * one automatic refinement round when the patch is broken or still vulnerable
"""
from __future__ import annotations

import ast
import difflib
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from pathlib import Path

from backend.agents.rule_patcher import RulePatcher
from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended, severity_counts_from
from backend.scanners.sast_scanner import (CODE_EXEC_FUNCS, DESER_FUNCS, OS_CMD_FUNCS, PATH_SINKS, RULES, SASTScanner,
                                           SQL_EXEC_FUNCS, SUBPROCESS_FUNCS, YAML_LOAD)

ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
load_dotenv(ENV_FILE)

DEFAULT_GROQ_MODELS = ["llama-3.3-70b-versatile"]
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
# Models Groq has retired/deprecated: silently dropped even if listed in GROQ_MODELS.
RETIRED_MODELS = {"qwen-2.5-coder-32b", "qwen-2.5-32b", "llama3-70b-8192", "llama3-8b-8192", "mixtral-8x7b-32768",
                  "gemma-7b-it", "gemma2-9b-it", "llama-3.1-70b-versatile", "llama-3.2-90b-vision-preview"}
LARGE_INPUT_CHARS = 24_000         # beyond this Gemini (large context) is preferred
REQUEST_TIMEOUT_S = 90

SYSTEM_PROMPT = """You are CyberGuard, a senior application-security engineer who repairs vulnerable code.
You receive source code and a list of detected vulnerabilities. Produce a secure, minimal fix.

Rules:
- Fix every listed vulnerability; do not introduce new ones.
- Preserve the original behaviour, public function/route signatures, imports that are still needed, and code style.
- Return the COMPLETE patched file in "patched_code" (no ellipses, no placeholders, no markdown fences).
- Prefer parameterized queries, argument-list subprocess calls, safe loaders (json / yaml.safe_load), path
  containment checks (resolve + is_relative_to), secrets from os.environ, and real authentication/authorization
  dependencies. Never hardcode secrets, even as defaults.
- Respond with ONE JSON object and nothing else, with exactly these string keys:
  "vulnerability_analysis": what is wrong, per finding (root cause, exploit scenario, impact, CWE),
  "patched_code": the full corrected source,
  "security_explanation": why the fix is secure and any residual risk or follow-up the developer must do,
  "diff_summary": a concise bullet-style summary of what changed (one line per change, with line references).
""" + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


class HealerUnavailable(RuntimeError):
    """No LLM provider could produce a valid remediation."""

    def __init__(self, message: str, attempts: list[dict]):
        super().__init__(message)
        self.attempts = attempts


class HealPayload(BaseModel):
    model_config = ConfigDict(extra="allow")   # lets *_ar bilingual sibling fields pass through untouched

    vulnerability_analysis: str
    patched_code: str = Field(min_length=1)
    security_explanation: str
    diff_summary: str
    dashboard: dict = Field(default_factory=dict)      # executive risk-gauge/radar/attack-chain/persona/hardening/novel-findings payload

    @field_validator("dashboard", mode="before")
    @classmethod
    def _coerce_dashboard(cls, v: Any) -> dict:
        return v if isinstance(v, dict) else {}

    @field_validator("vulnerability_analysis", "security_explanation", "diff_summary", mode="before")
    @classmethod
    def _coerce_text(cls, v: Any) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, list) and all(isinstance(x, str) for x in v):
            return "\n".join(f"- {x}" for x in v)
        return json.dumps(v, indent=2, ensure_ascii=False)

    @field_validator("patched_code", mode="before")
    @classmethod
    def _strip_fences(cls, v: Any) -> str:
        if not isinstance(v, str):
            raise ValueError("patched_code must be a string")
        m = re.match(r"^\s*```[a-zA-Z0-9_+-]*\n(.*?)\n```\s*$", v, re.S)
        return m.group(1) if m else v


@dataclass(frozen=True)
class ProviderSpec:
    provider: str      # "groq" | "gemini"
    model: str

    @property
    def key(self) -> str:
        return f"{self.provider}:{self.model}"


def _env_key(name: str) -> Optional[str]:
    v = (os.getenv(name) or "").strip().strip('"').strip("'")
    if not v or re.match(r"(?i)^(your[_-].*|xxx+|changeme|<.*>)$", v):
        return None
    return v


def extract_json(text: str) -> dict:
    """Parse a JSON object out of an LLM reply (tolerates code fences / surrounding prose)."""
    text = (text or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    candidates = [fence.group(1)] if fence else []
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start:end + 1])
    for c in candidates:
        try:
            return json.loads(c)
        except json.JSONDecodeError:
            continue
    raise ValueError("model reply did not contain a valid JSON object")


def classify_error(exc: BaseException) -> tuple[str, float]:
    """Map a provider exception to (kind, cooldown_seconds)."""
    status = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if isinstance(status, int):
        if status in (400, 401, 403) and any(w in text for w in ("api key", "api_key", "apikey", "invalid_api_key", "permission", "unauthenticated", "credential")):
            return "auth_error", 900.0
        if status == 429 or "ratelimit" in name or "resource_exhausted" in text:
            retry = 60.0
            headers = getattr(getattr(exc, "response", None), "headers", None)
            try:
                if headers and headers.get("retry-after"):
                    retry = max(float(headers["retry-after"]), 1.0)
            except (ValueError, TypeError):
                pass
            return "rate_limited", retry
        if status in (401, 403):
            return "auth_error", 600.0
        if status in (400, 404) and any(w in text for w in ("model", "decommission", "not found", "not supported")):
            return "model_unavailable", 3600.0
        if status >= 500:
            return "provider_error", 30.0
    if "ratelimit" in name or "rate limit" in text or "quota" in text:
        return "rate_limited", 60.0
    if "timeout" in name or "timed out" in text or "connection" in name:
        return "network_error", 20.0
    return "error", 15.0


class HealerEngine:
    def __init__(self, groq_models: Optional[list[str]] = None, gemini_model: Optional[str] = None,
                 scanner: Optional[SASTScanner] = None):
        env_models = [m.strip() for m in os.getenv("GROQ_MODELS", "").split(",") if m.strip()]
        chosen = groq_models or env_models or DEFAULT_GROQ_MODELS
        self.groq_models = [m for m in chosen if m not in RETIRED_MODELS] or list(DEFAULT_GROQ_MODELS)
        self.gemini_model = gemini_model or os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL
        self.scanner = scanner or SASTScanner(use_semgrep=False)
        self._cooldown: dict[str, float] = {}
        self._lock = threading.Lock()
        # Pluggable transports (default: real SDKs). Signature: (api_key, model, system, user) -> str
        self.transports: dict[str, Callable[[str, str, str, str], str]] = {
            "groq": self._call_groq, "gemini": self._call_gemini}

    # -- configuration ---------------------------------------------------------
    def keys(self) -> dict[str, Optional[str]]:
        load_dotenv(ENV_FILE, override=False)
        return {"groq": _env_key("GROQ_API_KEY"), "gemini": _env_key("GEMINI_API_KEY")}

    def status(self) -> dict:
        k = self.keys()
        now = time.time()
        return {
            "groq": {"configured": bool(k["groq"]), "models": self.groq_models},
            "gemini": {"configured": bool(k["gemini"]), "models": [self.gemini_model]},
            "offline_engine": {"available": True, "description": "deterministic AST rewrite engine (no keys, no network)"},
            "cooldowns": {m: round(t - now, 1) for m, t in self._cooldown.items() if t > now},
        }

    def plan(self, code_len: int, n_findings: int, preferred: str = "auto") -> list[ProviderSpec]:
        """Provider order: Gemini 2.5 Flash (primary, large context) then Groq llama-3.3-70b
        (fallback).  An explicit preference of 'groq' reverses the order; 'offline' returns []."""
        groq = [ProviderSpec("groq", m) for m in self.groq_models]
        gem = [ProviderSpec("gemini", self.gemini_model)]
        preferred = (preferred or "auto").lower()
        if preferred == "offline":
            return []
        if preferred == "groq":
            return groq + gem
        return gem + groq

    # -- transports ------------------------------------------------------------
    def _call_groq(self, api_key: str, model: str, system: str, user: str) -> str:
        from groq import Groq
        client = Groq(api_key=api_key, timeout=REQUEST_TIMEOUT_S, max_retries=0)
        resp = client.chat.completions.create(
            model=model, temperature=0.0, max_tokens=8000,
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}])
        return resp.choices[0].message.content or ""

    def _call_gemini(self, api_key: str, model: str, system: str, user: str) -> str:
        from google import genai
        from google.genai import types
        client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=REQUEST_TIMEOUT_S * 1000))
        resp = client.models.generate_content(
            model=model, contents=user,
            config=types.GenerateContentConfig(system_instruction=system, temperature=0.0,
                                               response_mime_type="application/json", max_output_tokens=16000))
        return resp.text or ""

    # -- rich raw-context helpers ----------------------------------------------
    _DATAFLOW_SINK_GROUPS: tuple[tuple[str, set], ...] = (
        ("SQL execution", SQL_EXEC_FUNCS), ("OS command execution", OS_CMD_FUNCS),
        ("subprocess execution", SUBPROCESS_FUNCS), ("dynamic code execution", CODE_EXEC_FUNCS),
        ("unsafe deserialization", DESER_FUNCS), ("unsafe YAML load", YAML_LOAD), ("filesystem path sink", PATH_SINKS),
    )

    @classmethod
    def detect_dataflow_sinks(cls, code: str) -> list[str]:
        """Grep the raw source for known dangerous-sink call names (SQL exec, shell/subprocess, eval/exec,
        pickle/yaml deserialization, filesystem paths) actually present in THIS file, so the LLM gets concrete
        dataflow-sink context instead of having to re-derive it from scratch."""
        hits: list[str] = []
        for label, names in cls._DATAFLOW_SINK_GROUPS:
            present = sorted({n for n in names if re.search(rf"(?<!def )(?<!class )\b{re.escape(n.split('.')[-1])}\s*\(", code)})
            if present:
                hits.append(f"{label}: {', '.join(present)}")
        return hits

    @staticmethod
    def summarize_ast(code: str) -> list[str]:
        """One line per top-level function/class/method with its line range - gives the model a structural map
        of the file (full source is still sent verbatim below; this is a navigable index on top of it)."""
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return []
        out: list[str] = []

        def walk(node: ast.AST, prefix: str = "") -> None:
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = ", ".join(a.arg for a in child.args.args)
                    end = getattr(child, "end_lineno", child.lineno)
                    out.append(f"{prefix}def {child.name}({args})  [lines {child.lineno}-{end}]")
                elif isinstance(child, ast.ClassDef):
                    end = getattr(child, "end_lineno", child.lineno)
                    out.append(f"{prefix}class {child.name}  [lines {child.lineno}-{end}]")
                    walk(child, prefix + "  ")

        walk(tree)
        return out[:60]

    @staticmethod
    def format_z3_obligations(obligations: Optional[list[dict]]) -> list[str]:
        """Render Z3 formal-verification obligations (proved/refuted invariants + counterexample witnesses)
        as plain-text lines so the LLM sees the EXACT counterexample constraints, not just a findings list."""
        lines: list[str] = []
        for o in (obligations or []):
            base = f"[{o.get('id')}] {o.get('property', '')} @ {o.get('function', '?')} line {o.get('line', '?')}: {o.get('status')}"
            if o.get("status") == "REFUTED" and o.get("witness"):
                base += f"  (Z3 counterexample - tainted/non-constant: {', '.join(o['witness'][:8])})"
            lines.append(base)
        return lines

    # -- prompt ---------------------------------------------------------------
    @staticmethod
    def build_prompt(code: str, language: str, filename: str, findings: list[dict],
                     description: Optional[str], feedback: Optional[str],
                     z3_obligations: Optional[list[dict]] = None) -> str:
        parts = [f"Language: {language}", f"File: {filename}", "", "## Detected vulnerabilities"]
        if findings:
            for i, f in enumerate(findings, 1):
                parts.append(f"{i}. [{f.get('rule_id')}] {f.get('title', '')} ({f.get('cwe', '')}) at line {f.get('line')}: "
                             f"{f.get('message')}\n   code: {f.get('snippet', '')}")
        else:
            parts.append("(no automated findings; audit the code yourself)")
        ast_map = HealerEngine.summarize_ast(code) if (language or "").lower() in ("python", "py") else []
        if ast_map:
            parts += ["", "## Function/class map (structural index of the full source below)"] + ast_map
        sinks = HealerEngine.detect_dataflow_sinks(code) if (language or "").lower() in ("python", "py") else []
        if sinks:
            parts += ["", "## Dataflow sinks actually present in this file"] + [f"- {s}" for s in sinks]
        z3_lines = HealerEngine.format_z3_obligations(z3_obligations)
        if z3_lines:
            parts += ["", "## Z3 formal-verification obligations (constraint-solver proof/counterexample for each "
                      "security invariant over this file's data-flow model - REFUTED means Z3 found a concrete "
                      "counterexample, i.e. a real way tainted/non-constant data reaches the sink)"] + [f"- {l}" for l in z3_lines]
        if description:
            parts += ["", "## Additional context from the user", description]
        if feedback:
            parts += ["", "## Problems with your previous patch - fix these", feedback]
        parts += ["", "## Source code (full AST-parseable source of the file)", "```", code, "```", "", "Return the JSON object now."]
        return "\n".join(parts)

    # -- main entry -----------------------------------------------------------
    def heal(self, code: str, language: str = "python", filename: str = "snippet.py",
             findings: Optional[list[dict]] = None, description: Optional[str] = None,
             provider: str = "auto", verify: bool = True, max_refinements: int = 1,
             feedback: Optional[str] = None, allow_offline: bool = True,
             z3_obligations: Optional[list[dict]] = None) -> dict:
        language = (language or "python").lower()
        is_py = language in ("python", "py")
        if findings is None and is_py:
            findings = [f.to_dict() for f in self.scanner.scan_source(code, filename) if not f.suppressed]
        findings = findings or []
        target_rules = {f["rule_id"] for f in findings if f.get("rule_id")}

        attempts: list[dict] = []
        best: Optional[dict] = None
        started = time.time()
        for round_no in range(max_refinements + 1):
            prompt = self.build_prompt(code, language, filename, findings, description, feedback, z3_obligations)
            try:
                if (provider or "auto").lower() == "offline":
                    raise HealerUnavailable("offline engine requested", attempts)
                payload, spec = self._route(prompt, len(code), len(findings), provider, attempts)
            except HealerUnavailable as exc:
                if not (allow_offline and is_py):
                    raise
                payload = self._offline(code, filename, findings, reason=str(exc))
                spec = ProviderSpec("offline", "rule-engine")
                attempts.append({"provider": "offline", "model": "rule-engine", "status": "ok",
                                 "reason": "all LLM providers unavailable" if exc.attempts else "requested"})
                max_refinements = 0   # deterministic: another round would give the same patch
            verification = self._verify(payload.patched_code, filename, target_rules) if (verify and is_py) else None
            candidate = {"payload": payload, "spec": spec, "verification": verification, "round": round_no}
            if best is None or self._score(candidate) >= self._score(best):
                best = candidate
            if verification is None or (verification["syntax_ok"] and not verification["remaining_targeted_findings"]) \
                    or spec.provider == "offline":
                break
            feedback = self._feedback(verification)
        assert best is not None
        p: HealPayload = best["payload"]
        diff = "".join(difflib.unified_diff(code.splitlines(True), p.patched_code.splitlines(True),
                                            fromfile=f"a/{filename}", tofile=f"b/{filename}"))
        fallback_dash = default_extended(severity_counts_from(findings), [f.get("title", "") for f in findings])
        return {
            "vulnerability_analysis": p.vulnerability_analysis,
            "patched_code": p.patched_code,
            "security_explanation": p.security_explanation,
            "diff_summary": p.diff_summary,
            "dashboard": parse_extended(p.dashboard, fallback_dash),
            **extract_ar_fields(p.model_extra or {}),
            "unified_diff": diff,
            "meta": {
                "provider": best["spec"].provider, "model": best["spec"].model,
                "refinement_rounds": best["round"], "latency_s": round(time.time() - started, 2),
                "input_findings": len(findings), "attempts": attempts,
                "verification": best["verification"],
            },
        }

    def _offline(self, code: str, filename: str, findings: list[dict], reason: str = "") -> HealPayload:
        """Deterministic remediation (RulePatcher) rendered in the same 4-field contract."""
        res = RulePatcher(self.scanner).patch(code, filename)
        if not res.changed:
            raise HealerUnavailable(f"{reason} The offline rule engine also found nothing it can fix safely.".strip(),
                                    [{"provider": "offline", "status": "failed", "reason": "no_applicable_rule"}])
        by_rule: dict[str, list[dict]] = {}
        for a in res.applied:
            by_rule.setdefault(a["rule_id"], []).append(a)
        analysis = []
        for f in findings:
            r = RULES.get(f.get("rule_id", ""))
            if r:
                analysis.append(f"- [{r.id}] {r.title} ({r.cwe}, {r.owasp}) at line {f.get('line')}: {f.get('message')}\n"
                                f"  Root cause: {r.description}")
        expl = []
        for rid, acts in by_rule.items():
            r = RULES[rid]
            expl.append(f"- {r.title}: {acts[0]['action']} ({len(acts)} site(s)). Best practice: {r.help}")
        if res.unresolved:
            expl.append("Needs manual review (no safe automatic rewrite): " + "; ".join(f"{u['rule_id']}@{u['line']}" for u in res.unresolved))
        expl.append("Deployment notes: set the environment variables introduced by the patch "
                    "(e.g. APP_AUTH_SECRET, SAFE_BASE_DIR, JWT_SECRET and each former hardcoded secret) and ROTATE any exposed credentials.")
        sm = difflib.SequenceMatcher(None, code.splitlines(), res.patched_code.splitlines())
        summary = []
        for tag, a1, a2, b1, b2 in sm.get_opcodes():
            if tag != "equal":
                new = res.patched_code.splitlines()[b1:b2]
                head = next((l.strip() for l in new if l.strip()), "(removed)")[:90]
                summary.append(f"- {tag} original lines {a1 + 1}-{a2} -> patched lines {b1 + 1}-{b2}: {head}")
        dashboard = default_extended(severity_counts_from(findings), [f.get("title", "") for f in findings])
        return HealPayload(vulnerability_analysis="\n".join(analysis) or "Static analysis findings were remediated.",
                           patched_code=res.patched_code, security_explanation="\n".join(expl),
                           diff_summary="\n".join(summary[:40]), dashboard=dashboard)

    @staticmethod
    def _score(c: dict) -> tuple:
        v = c["verification"]
        if v is None:
            return (1, 0)
        return (int(v["syntax_ok"]), -len(v["remaining_targeted_findings"]))

    def _route(self, prompt: str, code_len: int, n_findings: int, preferred: str,
               attempts: list[dict]) -> tuple[HealPayload, ProviderSpec]:
        keys = self.keys()
        chain = self.plan(code_len, n_findings, preferred)
        usable = False
        for spec in chain:
            entry = {"provider": spec.provider, "model": spec.model}
            if not keys.get(spec.provider):
                attempts.append({**entry, "status": "skipped", "reason": "missing_api_key"})
                continue
            with self._lock:
                until = self._cooldown.get(spec.key, 0)
            if until > time.time():
                attempts.append({**entry, "status": "skipped", "reason": f"cooldown ({until - time.time():.0f}s left)"})
                continue
            usable = True
            t0 = time.time()
            try:
                raw = self.transports[spec.provider](keys[spec.provider], spec.model, SYSTEM_PROMPT, prompt)  # type: ignore[arg-type]
                payload = HealPayload(**extract_json(raw))
                attempts.append({**entry, "status": "ok", "latency_s": round(time.time() - t0, 2)})
                return payload, spec
            except (ValueError, ValidationError, TypeError) as exc:
                attempts.append({**entry, "status": "failed", "reason": "invalid_output", "detail": str(exc)[:200]})
            except Exception as exc:  # provider SDK errors: rate limit, auth, network, 5xx ...
                kind, cool = classify_error(exc)
                with self._lock:
                    self._cooldown[spec.key] = time.time() + cool
                attempts.append({**entry, "status": "failed", "reason": kind, "detail": str(exc)[:200]})
        if not any(keys.values()):
            raise HealerUnavailable("No LLM API key configured. Set GROQ_API_KEY and/or GEMINI_API_KEY in .env "
                                    "(free keys: https://console.groq.com/keys , https://aistudio.google.com/apikey).", attempts)
        raise HealerUnavailable("All configured LLM providers failed or are rate-limited" if usable
                                else "All configured providers are cooling down after errors; retry shortly.", attempts)

    # -- generic JSON completion (used by the reverse-engineering report) ---------
    def complete_json(self, system: str, user: str, preferred: str = "auto") -> tuple[Optional[dict], dict]:
        """Ask the LLM chain (Gemini -> Groq) for a JSON object.  Never raises: returns (None, meta)
        when no provider is usable so that callers can fall back to a deterministic report."""
        keys, attempts = self.keys(), []
        for spec in self.plan(len(user), 0, preferred):
            entry = {"provider": spec.provider, "model": spec.model}
            if not keys.get(spec.provider):
                attempts.append({**entry, "status": "skipped", "reason": "missing_api_key"})
                continue
            with self._lock:
                until = self._cooldown.get(spec.key, 0)
            if until > time.time():
                attempts.append({**entry, "status": "skipped", "reason": "cooldown"})
                continue
            try:
                data = extract_json(self.transports[spec.provider](keys[spec.provider], spec.model, system, user))
                attempts.append({**entry, "status": "ok"})
                return data, {"provider": spec.provider, "model": spec.model, "attempts": attempts}
            except (ValueError, TypeError) as exc:
                attempts.append({**entry, "status": "failed", "reason": "invalid_output", "detail": str(exc)[:160]})
            except Exception as exc:
                kind, cool = classify_error(exc)
                with self._lock:
                    self._cooldown[spec.key] = time.time() + cool
                attempts.append({**entry, "status": "failed", "reason": kind, "detail": str(exc)[:160]})
        return None, {"provider": "offline", "model": "template", "attempts": attempts}

    # -- verification -----------------------------------------------------------
    def _verify(self, patched: str, filename: str, target_rules: set[str]) -> dict:
        try:
            ast.parse(patched)
            syntax_ok, err = True, None
        except SyntaxError as exc:
            syntax_ok, err = False, f"{exc.msg} (line {exc.lineno})"
        remaining: list[dict] = []
        all_after: list[dict] = []
        if syntax_ok:
            after = [f for f in self.scanner.scan_source(patched, filename) if not f.suppressed]
            all_after = [f.to_dict() for f in after]
            remaining = [f for f in all_after if f["rule_id"] in target_rules]
        return {"syntax_ok": syntax_ok, "syntax_error": err, "remaining_targeted_findings": remaining,
                "total_findings_after_patch": len(all_after),
                "resolved": syntax_ok and not remaining}

    @staticmethod
    def _feedback(v: dict) -> str:
        if not v["syntax_ok"]:
            return f"The patched code has a Python syntax error: {v['syntax_error']}. Return complete, valid code."
        lines = [f"- [{f['rule_id']}] line {f['line']}: {f['message']}" for f in v["remaining_targeted_findings"]]
        return "A re-scan of your patched code still reports:\n" + "\n".join(lines) + "\nFix these too."


_engine: Optional[HealerEngine] = None


def get_engine() -> HealerEngine:
    global _engine
    if _engine is None:
        _engine = HealerEngine()
    return _engine
