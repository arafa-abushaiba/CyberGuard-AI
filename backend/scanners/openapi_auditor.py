"""
OpenAPI 3.x / Swagger 2.0 defensive auditor (OWASP API Security Top 10, 2023 edition).

Input : openapi.json / swagger.yaml (text or dict).   Output: findings, security score 0-100,
per-category scores, and an auto-hardened copy of the specification that is re-audited so the
improvement is measurable.  Pure Python (json + PyYAML); no network.

Checks
  API1  Broken Object Level Authorization (BOLA / IDOR)
  API2  Broken Authentication (no auth, weak schemes, credentials in URL, cleartext transport)
  API3  Broken Object Property Level Authorization (excessive data exposure, mass assignment)
  API4  Unrestricted Resource Consumption (missing rate limiting, unbounded lists/strings)
  API5  Broken Function Level Authorization (unauthenticated admin / internal functions)
  API7  Server Side Request Forgery surface (URL-accepting inputs)
  API8  Security Misconfiguration (secrets in query string, missing global security)
  API9  Improper Inventory Management (deprecated operations still exposed)
"""
from __future__ import annotations

import copy
import json
import math
import re
from typing import Any, Iterator, Optional

import yaml

from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended, severity_counts_from
from backend.rag.enrich import kev_matches_for, kev_prompt_block

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
SEVERITY_WEIGHT = {"CRITICAL": 18.0, "HIGH": 10.0, "MEDIUM": 4.0, "LOW": 1.5}
CATEGORIES = {
    "API1": "API1:2023 Broken Object Level Authorization",
    "API2": "API2:2023 Broken Authentication",
    "API3": "API3:2023 Broken Object Property Level Authorization",
    "API4": "API4:2023 Unrestricted Resource Consumption",
    "API5": "API5:2023 Broken Function Level Authorization",
    "API7": "API7:2023 Server Side Request Forgery",
    "API8": "API8:2023 Security Misconfiguration",
    "API9": "API9:2023 Improper Inventory Management",
}
PUBLIC_PATH = re.compile(r"(?i)(login|logout|signin|signup|sign-up|register|health|ping|status|version|docs|openapi|swagger|token|oauth|callback|public|well-known|metrics)")
AUTH_PATH = re.compile(r"(?i)(login|signin|token|auth|password|reset|otp|verify|register|signup)")
ADMIN_PATH = re.compile(r"(?i)(/admin|/internal|/manage|/management|/debug|/actuator|/superuser|/backoffice)")
ID_NAME = re.compile(r"(?i)(^id$|_id$|Id$|^uid$|^uuid$|^pk$)")
SENSITIVE_PROP = re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|ssn|social[_-]?security|credit[_-]?card|card[_-]?number|cvv|iban|salt|password[_-]?hash|otp|^hash$)")
TOKEN_PROP = re.compile(r"(?i)^(access_?token|refresh_?token|id_?token|token)$")
PRIVILEGED_PROP = re.compile(r"(?i)^(role|roles|is_?admin|admin|is_?staff|is_?superuser|permissions?|privileges?|scopes?|verified|is_?verified|balance|credit|account_?type)$")
URL_NAME = re.compile(r"(?i)(^|_)(url|uri|callback|webhook|redirect|link|endpoint|image_?url|avatar_?url)$|^(url|uri|callback|webhook|redirect_?uri|redirect_?url)$")
CRED_PARAM = re.compile(r"(?i)^(password|passwd|token|access_?token|api[_-]?key|apikey|secret|auth)$")
PAGINATION = re.compile(r"(?i)^(limit|page|per_?page|page_?size|size|offset|cursor|skip|take|count)$")
RATE_HEADER = re.compile(r"(?i)(ratelimit|rate-limit|retry-after|x-rate)")


class SpecError(ValueError):
    pass


def load_spec(text_or_dict: Any) -> dict:
    if isinstance(text_or_dict, dict):
        spec = text_or_dict
    else:
        text = str(text_or_dict)
        try:
            spec = json.loads(text)
        except json.JSONDecodeError:
            try:
                spec = yaml.safe_load(text)
            except yaml.YAMLError as exc:
                raise SpecError(f"Not valid JSON or YAML: {exc}") from exc
    if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec):
        raise SpecError("Document is not an OpenAPI 3.x / Swagger 2.0 specification (missing 'openapi' or 'swagger' key)")
    if not isinstance(spec.get("paths"), dict):
        raise SpecError("Specification has no 'paths' object")
    return spec


class _Ctx:
    def __init__(self, spec: dict):
        self.spec = spec
        self.v3 = "openapi" in spec

    def resolve(self, obj: Any, _depth: int = 0) -> Any:
        while isinstance(obj, dict) and "$ref" in obj and isinstance(obj["$ref"], str) and obj["$ref"].startswith("#/") and _depth < 20:
            cur: Any = self.spec
            for part in obj["$ref"][2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                cur = cur.get(part, {}) if isinstance(cur, dict) else {}
            obj, _depth = cur, _depth + 1
        return obj if isinstance(obj, dict) else {}

    def operations(self) -> Iterator[tuple[str, str, dict, dict]]:
        for path, item in self.spec["paths"].items():
            item = self.resolve(item)
            for m in HTTP_METHODS:
                if isinstance(item.get(m), dict):
                    yield path, m, item[m], item

    def params(self, item: dict, op: dict) -> list[dict]:
        out = {}
        for p in [*(item.get("parameters") or []), *(op.get("parameters") or [])]:
            p = self.resolve(p)
            if p.get("name"):
                out[(p.get("in"), p["name"])] = p
        return list(out.values())

    def request_schemas(self, op: dict) -> list[dict]:
        if self.v3:
            body = self.resolve(op.get("requestBody", {}))
            return [c["schema"] for c in (body.get("content") or {}).values() if isinstance(c, dict) and "schema" in c]
        return [self.resolve(p).get("schema") for p in op.get("parameters", []) if self.resolve(p).get("in") == "body" and self.resolve(p).get("schema")]

    def response_schemas(self, op: dict) -> list[tuple[str, dict]]:
        out = []
        for code, r in (op.get("responses") or {}).items():
            r = self.resolve(r)
            if self.v3:
                out += [(str(code), c["schema"]) for c in (r.get("content") or {}).values() if isinstance(c, dict) and "schema" in c]
            elif "schema" in r:
                out.append((str(code), r["schema"]))
        return out

    def walk(self, schema: Any, prefix: str = "", seen: frozenset = frozenset(), depth: int = 0) -> Iterator[tuple[str, str, dict]]:
        """Yield (dotted path, property name, schema) for every property reachable from `schema`."""
        if depth > 6 or not isinstance(schema, dict):
            return
        ref = schema.get("$ref")
        if ref:
            if ref in seen:
                return
            seen = seen | {ref}
        s = self.resolve(schema)
        for key in ("allOf", "oneOf", "anyOf"):
            for sub in s.get(key, []) or []:
                yield from self.walk(sub, prefix, seen, depth + 1)
        if "items" in s:
            yield from self.walk(s["items"], prefix + "[]", seen, depth + 1)
        for name, sub in (s.get("properties") or {}).items():
            resolved = self.resolve(sub)
            yield (f"{prefix}.{name}" if prefix else name), name, resolved
            yield from self.walk(sub, f"{prefix}.{name}" if prefix else name, seen, depth + 1)

    def is_secured(self, op: dict) -> bool:
        sec = op.get("security", self.spec.get("security"))
        return isinstance(sec, list) and len(sec) > 0 and all(bool(e) for e in sec)

    def scheme_defs(self) -> dict:
        return (self.spec.get("components", {}) or {}).get("securitySchemes", {}) if self.v3 else (self.spec.get("securityDefinitions", {}) or {})


def _servers(ctx: _Ctx) -> list[str]:
    if ctx.v3:
        return [s.get("url", "") for s in ctx.spec.get("servers", []) if isinstance(s, dict)]
    host, base = ctx.spec.get("host", ""), ctx.spec.get("basePath", "")
    return [f"{sch}://{host}{base}" for sch in ctx.spec.get("schemes", ["http"])] if host else []


class OpenAPIAuditor:
    def audit(self, text_or_dict: Any, include_hardened: bool = True, ai: bool = False, engine: Any = None, provider: str = "auto",
              site_artifacts: Optional[dict] = None) -> dict:
        spec = load_spec(text_or_dict)
        findings = self._findings(spec)
        report = self._report(spec, findings)
        if include_hardened:
            hardened, actions = harden_spec(spec)
            after = self._report(hardened, self._findings(hardened))
            report["hardening"] = {
                "actions": actions, "score_before": report["score"], "score_after": after["score"], "grade_after": after["grade"],
                "findings_after": after["summary"]["total"], "category_scores_after": after["category_scores"],
                "remaining": [{"id": f["rule"], "title": f["title"], "severity": f["severity"], "path": f["path"], "method": f["method"],
                               "note": "needs server-side code / design change (cannot be proven from the specification alone)"}
                              for f in after["findings"]],
                "fixed_spec": hardened,
                "fixed_spec_yaml": yaml.safe_dump(hardened, sort_keys=False, allow_unicode=True),
            }
        kev_terms = [f["category"] for f in findings[:8]] + [f["rule"] for f in findings[:8]] + [report["title"]]
        report["kev_matches"] = kev_matches_for(kev_terms, limit=8)
        report["ai_threat_report"] = ai_threat_report(report, spec, engine if ai else None, provider, site_artifacts)
        return report

    # ------------------------------------------------------------------ scoring
    def _report(self, spec: dict, findings: list[dict]) -> dict:
        by_rule: dict[str, list[dict]] = {}
        for f in findings:
            by_rule.setdefault(f["rule"], []).append(f)
        deduction = 0.0
        cat_ded = {k: 0.0 for k in CATEGORIES}
        for rule, fs in by_rule.items():
            d = SEVERITY_WEIGHT[fs[0]["severity"]] * min(len(fs), 3)       # diminishing: at most 3 hits per rule count
            deduction += d
            cat_ded[fs[0]["category_id"]] += d
        score = max(0, min(100, round(100 * math.exp(-deduction / 90))))
        grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 50 else "F"
        sev = {s: 0 for s in SEVERITY_WEIGHT}
        for f in findings:
            sev[f["severity"]] += 1
        ctx = _Ctx(spec)
        return {
            "title": (spec.get("info") or {}).get("title", "API"), "spec_version": spec.get("openapi") or spec.get("swagger"),
            "operations": sum(1 for _ in ctx.operations()), "score": score, "grade": grade,
            "category_scores": {CATEGORIES[k]: round(100 * math.exp(-v / 45)) for k, v in cat_ded.items()},
            "summary": {"total": len(findings), "by_severity": sev, "by_category": {CATEGORIES[k]: sum(1 for f in findings if f["category_id"] == k) for k in CATEGORIES}},
            "findings": sorted(findings, key=lambda f: (-SEVERITY_WEIGHT[f["severity"]], f["rule"], f["path"])),
        }

    # ------------------------------------------------------------------ rules
    def _findings(self, spec: dict) -> list[dict]:
        ctx = _Ctx(spec)
        out: list[dict] = []

        def add(rule: str, cat: str, sev: str, title: str, desc: str, fix: str, path: str = "", method: str = "", evidence: str = "") -> None:
            out.append({"rule": rule, "category_id": cat, "category": CATEGORIES[cat], "severity": sev, "title": title, "description": desc,
                        "fix": fix, "path": path, "method": method.upper(), "evidence": evidence})

        ops = list(ctx.operations())
        schemes = ctx.scheme_defs()
        global_sec = spec.get("security")
        any_security = bool(global_sec) or any(op.get("security") for _, _, op, _ in ops)

        if not schemes and not any_security:
            add("API2-NOAUTH", "API2", "CRITICAL", "API defines no authentication at all",
                "No securitySchemes/securityDefinitions and no security requirements exist: every operation is anonymous.",
                "Define a scheme (e.g. OAuth2 / HTTP bearer JWT) and apply it globally with a top-level `security` requirement.")
        elif schemes and not global_sec:
            add("API8-NOGLOBALSEC", "API8", "MEDIUM", "No global security requirement",
                "Security schemes are declared but no top-level `security` applies them by default; new operations are anonymous unless remembered.",
                "Add a top-level `security` list and opt out explicitly (security: []) only for public endpoints.")

        for name, sch in schemes.items():
            sch = ctx.resolve(sch)
            t = sch.get("type")
            if t == "http" and str(sch.get("scheme", "")).lower() == "basic" or t == "basic":
                add("API2-BASIC", "API2", "MEDIUM", f"HTTP Basic authentication ({name})",
                    "Basic auth sends reusable credentials on every request and cannot express scopes or expiry.",
                    "Use short-lived bearer tokens (OAuth2 / JWT).")
            if t == "apiKey" and sch.get("in") == "query":
                add("API2-KEYINURL", "API2", "HIGH", f"API key in query string ({name})",
                    "Keys in URLs leak through logs, browser history, proxies and Referer headers.", "Move the key to a header (Authorization / X-API-Key).")
            if t == "oauth2" and "implicit" in (sch.get("flows") or {}) or (t == "oauth2" and sch.get("flow") == "implicit"):
                add("API2-IMPLICIT", "API2", "MEDIUM", f"OAuth2 implicit flow ({name})",
                    "The implicit flow exposes access tokens in the browser URL and is deprecated by OAuth 2.1.", "Use authorization code + PKCE.")

        for url in _servers(ctx):
            if url.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\])", url):
                add("API2-CLEARTEXT", "API2", "HIGH", "API served over cleartext HTTP", f"Server URL {url} allows credential and data interception.",
                    "Serve exclusively over HTTPS (TLS 1.2+), redirect/disable HTTP.", evidence=url)

        has_429 = any("429" in (op.get("responses") or {}) for _, _, op, _ in ops)
        has_rate_hdr = any(RATE_HEADER.search(json.dumps(op.get("responses") or {})) for _, _, op, _ in ops) or \
            RATE_HEADER.search(json.dumps((spec.get("components") or {}).get("headers", {}) or {})) is not None
        if ops and not has_429 and not has_rate_hdr:
            add("API4-NORATELIMIT", "API4", "HIGH", "No rate limiting documented anywhere",
                "No operation documents a 429 response or RateLimit/Retry-After headers: brute force, scraping and denial-of-wallet are unconstrained.",
                "Enforce per-client rate limits at the gateway and document 429 + X-RateLimit-* / Retry-After.")

        unbounded_arrays: list[str] = []
        unbounded_strings: list[str] = []
        for path, method, op, item in ops:
            loc = f"{method.upper()} {path}"
            params = ctx.params(item, op)
            secured = ctx.is_secured(op)
            public = bool(PUBLIC_PATH.search(path))
            admin = bool(ADMIN_PATH.search(path))
            responses = op.get("responses") or {}

            # --- authentication / function level authorization
            if not secured and not public:
                if admin:
                    add("API5-ADMINNOAUTH", "API5", "CRITICAL", "Administrative/internal endpoint without authentication",
                        f"{loc} looks privileged but has no effective security requirement.", "Require authentication and an admin role/scope; ideally do not expose it publicly.", path, method)
                else:
                    add("API2-OPNOAUTH", "API2", "HIGH", "Operation has no authentication", f"{loc} is anonymous (no security requirement applies).",
                        "Apply a security requirement or document why the endpoint is intentionally public.", path, method)
            if secured and admin:
                sec = op.get("security", spec.get("security")) or []
                scoped = any(scopes for req in sec for scopes in req.values())
                if not scoped:
                    add("API5-NOSCOPE", "API5", "MEDIUM", "Admin endpoint secured without roles/scopes",
                        f"{loc} requires authentication but no role/scope distinguishes administrators from ordinary users.",
                        "Use an OAuth2 scheme with an admin scope, and enforce it server-side.", path, method)
            if AUTH_PATH.search(path) and method in ("post", "put") and "429" not in responses:
                add("API4-AUTHNORATE", "API4", "MEDIUM", "Authentication endpoint without throttling", f"{loc} does not document a 429 response (credential stuffing / brute force).",
                    "Add strict per-IP/per-account rate limits and lockout; document 429.", path, method)

            # --- BOLA / IDOR
            id_params = [p for p in params if p.get("in") == "path" and ID_NAME.search(p["name"])]
            if id_params:
                names = ", ".join("{" + p["name"] + "}" for p in id_params)
                if not secured and not public:
                    add("API1-BOLA-NOAUTH", "API1", "HIGH", "Object access by ID without authentication (BOLA)",
                        f"{loc} accepts {names} and is anonymous: any caller can enumerate objects.", "Require authentication and verify object ownership on every call.", path, method, names)
                elif not any(c in responses for c in ("403", "404")):
                    add("API1-BOLA", "API1", "MEDIUM", "Object-level authorization not evident (BOLA/IDOR)",
                        f"{loc} fetches objects by {names} but documents neither 403 nor 404 for foreign objects.",
                        "Check ownership/permission server-side for every object ID and document 403/404.", path, method, names)
                if any((ctx.resolve(p.get("schema", p)) or {}).get("type") == "integer" for p in id_params):
                    add("API1-SEQID", "API1", "LOW", "Sequential integer identifiers", f"{loc} uses guessable integer IDs, easing enumeration.",
                        "Use UUIDv4/ULID identifiers in addition to authorization checks.", path, method, names)

            # --- sensitive data in URL, SSRF surface, pagination
            for p in params:
                sch = ctx.resolve(p.get("schema", p))
                if p.get("in") == "query" and CRED_PARAM.search(p["name"]):
                    add("API8-SECRETQUERY", "API8", "HIGH", "Credential/secret passed in query string", f"{loc} takes '{p['name']}' as a query parameter; URLs are logged and cached.",
                        "Send credentials in the Authorization header or request body.", path, method, p["name"])
                if URL_NAME.search(p["name"]) and (sch.get("type") in (None, "string")) and p.get("in") in ("query", "path", "formData") and "pattern" not in sch:
                    add("API7-SSRF", "API7", "MEDIUM", "User-supplied URL parameter (SSRF surface)", f"{loc} fetches/redirects to '{p['name']}' provided by the client.",
                        "Allow-list destinations, block private/link-local ranges, and require https.", path, method, p["name"])
                if PAGINATION.match(p["name"]) and sch.get("type") == "integer" and p["name"].lower() in ("limit", "per_page", "perpage", "page_size", "pagesize", "size", "count", "take") \
                        and "maximum" not in sch:
                    add("API4-NOMAX", "API4", "MEDIUM", "Pagination limit without maximum", f"{loc} parameter '{p['name']}' has no upper bound.",
                        "Set `maximum` (e.g. 100) and a default.", path, method, p["name"])

            # --- schemas: exposure, mass assignment, bounds
            returns_array = False
            for code, sch in ctx.response_schemas(op):
                if not code.startswith("2"):
                    continue
                root = ctx.resolve(sch)
                if root.get("type") == "array":
                    returns_array = True
                    if "maxItems" not in root:
                        unbounded_arrays.append(loc)
                if root.get("type") == "object" and not root.get("properties") and not root.get("allOf") and root.get("additionalProperties", True) is not False \
                        and "$ref" not in sch:
                    add("API3-FREEFORM", "API3", "MEDIUM", "Free-form response object", f"{loc} returns an unconstrained object; the server may leak entire internal records.",
                        "Define an explicit response schema with only intended fields.", path, method)
                for dotted, name, sub in ctx.walk(sch):
                    if SENSITIVE_PROP.search(name) and not sub.get("writeOnly"):
                        add("API3-EXPOSURE", "API3", "CRITICAL" if re.search(r"(?i)(password|secret|private|ssn|card|cvv|hash)", name) else "HIGH",
                            "Sensitive field exposed in response (excessive data exposure)", f"{loc} [{code}] returns '{dotted}'.",
                            "Remove the field from the response schema/serializer; return only what the client needs.", path, method, dotted)
                    elif TOKEN_PROP.match(name) and not AUTH_PATH.search(path) and not sub.get("writeOnly"):
                        add("API3-EXPOSURE", "API3", "HIGH", "Token exposed in non-authentication response", f"{loc} [{code}] returns '{dotted}'.",
                            "Only authentication endpoints should issue tokens.", path, method, dotted)
            if method == "get" and returns_array and not any(PAGINATION.match(p["name"]) for p in params):
                add("API4-NOPAGINATION", "API4", "MEDIUM", "Collection endpoint without pagination", f"{loc} returns an array with no limit/page/cursor parameter.",
                    "Add pagination parameters with a bounded maximum.", path, method)

            if method in ("post", "put", "patch"):
                for sch in ctx.request_schemas(op):
                    root = ctx.resolve(sch)
                    for dotted, name, sub in ctx.walk(sch):
                        if PRIVILEGED_PROP.match(name) and not admin:
                            add("API3-MASSASSIGN", "API3", "HIGH", "Privileged property accepted in request (mass assignment)",
                                f"{loc} lets clients set '{dotted}', enabling privilege escalation.", "Remove privileged fields from the input schema; set them server-side only.", path, method, dotted)
                        if sub.get("type") == "string" and not any(k in sub for k in ("maxLength", "enum", "format", "pattern")) and not sub.get("readOnly"):
                            unbounded_strings.append(f"{loc}:{dotted}")
                        if sub.get("type") == "array" and "maxItems" not in sub:
                            unbounded_arrays.append(f"{loc}:{dotted}")
                        if URL_NAME.search(name) and sub.get("type") == "string" and "pattern" not in sub:
                            add("API7-SSRF", "API7", "MEDIUM", "User-supplied URL in request body (SSRF surface)", f"{loc} accepts '{dotted}' and may fetch it server-side.",
                                "Allow-list destinations, require https, block internal address ranges.", path, method, dotted)
                    if root.get("type") == "object" and root.get("additionalProperties", True) is not False and "properties" in root:
                        add("API3-ADDLPROPS", "API3", "LOW", "Request object accepts unknown properties", f"{loc} does not set additionalProperties: false.",
                            "Reject undeclared fields to prevent mass assignment.", path, method)
            if op.get("deprecated"):
                add("API9-DEPRECATED", "API9", "LOW", "Deprecated operation still exposed", f"{loc} is deprecated but remains reachable.",
                    "Retire it or restrict access; track versions in an API inventory.", path, method)

        if unbounded_arrays:
            add("API4-ARRAYS", "API4", "MEDIUM", "Arrays without maxItems", f"{len(unbounded_arrays)} array schema(s) are unbounded (e.g. {unbounded_arrays[0]}).",
                "Set maxItems on every array and enforce request size limits.", evidence="; ".join(unbounded_arrays[:5]))
        if unbounded_strings:
            add("API4-STRINGS", "API4", "LOW", "String inputs without maxLength", f"{len(unbounded_strings)} request string(s) are unbounded (e.g. {unbounded_strings[0]}).",
                "Set maxLength/pattern on every string input.", evidence="; ".join(unbounded_strings[:5]))
        # de-duplicate identical findings
        seen, uniq = set(), []
        for f in out:
            k = (f["rule"], f["path"], f["method"], f["evidence"])
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        return uniq


# =========================================================================== #
# Auto-hardening
# =========================================================================== #
def harden_spec(spec_in: dict) -> tuple[dict, list[str]]:
    spec = copy.deepcopy(spec_in)
    ctx = _Ctx(spec)
    actions: list[str] = []
    v3 = ctx.v3

    # 1. authentication scheme + global security -------------------------------------------------
    defs = spec.setdefault("components", {}).setdefault("securitySchemes", {}) if v3 else spec.setdefault("securityDefinitions", {})
    bearer = "bearerAuth"
    if bearer not in defs:
        defs[bearer] = {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"} if v3 else {"type": "apiKey", "in": "header", "name": "Authorization", "description": "Bearer <JWT>"}
        actions.append("Added JWT bearer security scheme 'bearerAuth'")
    for name, sch in list(defs.items()):
        sch = ctx.resolve(sch)
        weak = (sch.get("type") == "http" and str(sch.get("scheme", "")).lower() == "basic") or sch.get("type") == "basic" \
            or (sch.get("type") == "apiKey" and sch.get("in") == "query")
        if weak and name != bearer:
            del defs[name]
            for holder in [spec, *[op for _, _, op, _ in ctx.operations()]]:
                if isinstance(holder.get("security"), list):
                    holder["security"] = [{bearer: []} if name in r else r for r in holder["security"]]
            actions.append(f"Replaced weak scheme '{name}' with bearerAuth")
    if not spec.get("security"):
        spec["security"] = [{bearer: []}]
        actions.append("Applied bearerAuth globally (top-level security)")

    # 2. https only ------------------------------------------------------------------------------
    if v3:
        for s in spec.get("servers", []) or []:
            if isinstance(s, dict) and s.get("url", "").startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)", s["url"]):
                s["url"] = "https://" + s["url"][len("http://"):]
                actions.append("Server URL switched to https")
    elif "http" in (spec.get("schemes") or []):
        spec["schemes"] = ["https"]
        actions.append("Swagger schemes restricted to https")

    # reusable responses -------------------------------------------------------------------------
    rl_headers = {"Retry-After": {"description": "Seconds to wait before retrying", "schema": {"type": "integer"}} if v3 else {"type": "integer", "description": "Seconds to wait"},
                  "X-RateLimit-Limit": {"description": "Requests allowed per window", "schema": {"type": "integer"}} if v3 else {"type": "integer"},
                  "X-RateLimit-Remaining": {"description": "Requests left in window", "schema": {"type": "integer"}} if v3 else {"type": "integer"}}
    err_schema = {"type": "object", "properties": {"error": {"type": "string", "maxLength": 200}}, "additionalProperties": False}

    def resp(desc: str, headers: bool = False) -> dict:
        r: dict = {"description": desc}
        if v3:
            r["content"] = {"application/json": {"schema": err_schema}}
        else:
            r["schema"] = err_schema
        if headers:
            r["headers"] = copy.deepcopy(rl_headers)
        return r

    added_resp = 0
    changed_schemas: set[int] = set()
    for path, method, op, item in list(ctx.operations()):
        public = bool(PUBLIC_PATH.search(path))
        admin = bool(ADMIN_PATH.search(path))
        responses = op.setdefault("responses", {})
        if op.get("security") == [] and not public:
            del op["security"]
            actions.append(f"Removed anonymous override on {method.upper()} {path}")
        if admin:
            sec = op.get("security", spec.get("security")) or []
            if not any(s for r in sec for s in r.values()):
                op["security"] = [{bearer: ["admin"]}] if v3 else [{bearer: []}]
                actions.append(f"Required admin scope on {method.upper()} {path}") if v3 else None
        secured = ctx.is_secured(op)
        wanted = {"429": resp("Too many requests - rate limit exceeded", headers=True)}
        if secured:
            wanted.update({"401": resp("Authentication required"), "403": resp("Forbidden - not allowed to access this object")})
        if any(p.get("in") == "path" and ID_NAME.search(p["name"]) for p in ctx.params(item, op)):
            wanted["404"] = resp("Object not found")
        for code, r in wanted.items():
            if code not in responses:
                responses[code] = r
                added_resp += 1

        # parameters ---------------------------------------------------------------------------------
        params = op.get("parameters") or []
        for p in params:
            rp = ctx.resolve(p)
            target = p if "$ref" not in p else rp
            if rp.get("in") == "query" and CRED_PARAM.search(rp.get("name", "")):
                target["in"] = "header"
                actions.append(f"Moved credential parameter '{rp['name']}' from query to header ({method.upper()} {path})")
            sch = target.get("schema", target) if v3 else target
            if rp.get("in") in ("query", "formData") and URL_NAME.search(rp.get("name", "")) and isinstance(sch, dict) and "pattern" not in sch:
                sch.update({"type": "string", "format": "uri", "pattern": "^https://"})
                actions.append(f"Constrained URL parameter '{rp['name']}' to https URIs")
            if isinstance(sch, dict) and rp.get("in") == "query" and rp.get("name", "").lower() in ("limit", "per_page", "page_size", "size", "count", "take") \
                    and sch.get("type") == "integer":
                sch.setdefault("minimum", 1)
                sch.setdefault("maximum", 100)
                sch.setdefault("default", 20)
        returns_array = any(ctx.resolve(s).get("type") == "array" for c, s in ctx.response_schemas(op) if c.startswith("2"))
        if method == "get" and returns_array and not any(PAGINATION.match(ctx.resolve(p).get("name", "")) for p in params):
            lim = {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}} if v3 else \
                  {"name": "limit", "in": "query", "required": False, "type": "integer", "minimum": 1, "maximum": 100, "default": 20}
            off = {"name": "offset", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 0, "default": 0}} if v3 else \
                  {"name": "offset", "in": "query", "required": False, "type": "integer", "minimum": 0, "default": 0}
            op["parameters"] = [*params, lim, off]
            actions.append(f"Added bounded pagination (limit<=100, offset) to GET {path}")

        # schemas --------------------------------------------------------------------------------------
        for code, sch in ctx.response_schemas(op):
            if code.startswith("2"):
                _harden_response_schema(ctx, sch, changed_schemas, actions, path, token_ok=bool(AUTH_PATH.search(path)))
        if method in ("post", "put", "patch"):
            for sch in ctx.request_schemas(op):
                _harden_request_schema(ctx, sch, changed_schemas, actions, path, allow_privileged=admin)
    if added_resp:
        actions.append(f"Documented {added_resp} security responses (401/403/404/429 with Retry-After & X-RateLimit-* headers)")
    # 3. cap unbounded arrays everywhere
    n = 0
    for sub in _iter_dicts(spec.get("components", {}) if v3 else spec.get("definitions", {})):
        if sub.get("type") == "array" and "maxItems" not in sub:
            sub["maxItems"] = 100
            n += 1
    for _, _, op, _ in ctx.operations():
        for _, sch in ctx.response_schemas(op):
            for sub in _iter_dicts(sch):
                if sub.get("type") == "array" and "maxItems" not in sub:
                    sub["maxItems"] = 100
                    n += 1
    if n:
        actions.append(f"Set maxItems: 100 on {n} unbounded array schema(s)")
    return spec, list(dict.fromkeys(actions))


def _iter_dicts(obj: Any) -> Iterator[dict]:
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from _iter_dicts(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_dicts(v)


def _targets(ctx: _Ctx, schema: Any, depth: int = 0, seen: frozenset = frozenset()) -> Iterator[dict]:
    """Yield the *actual* (referenced) schema objects so edits mutate shared components once."""
    if depth > 6 or not isinstance(schema, dict):
        return
    ref = schema.get("$ref")
    if ref:
        if ref in seen:
            return
        seen = seen | {ref}
    s = ctx.resolve(schema)
    yield s
    for key in ("allOf", "oneOf", "anyOf"):
        for sub in s.get(key, []) or []:
            yield from _targets(ctx, sub, depth + 1, seen)
    if "items" in s:
        yield from _targets(ctx, s["items"], depth + 1, seen)
    for sub in (s.get("properties") or {}).values():
        yield from _targets(ctx, sub, depth + 1, seen)


def _harden_response_schema(ctx: _Ctx, schema: dict, done: set, actions: list, path: str, token_ok: bool) -> None:
    for s in _targets(ctx, schema):
        if id(s) in done or not isinstance(s.get("properties"), dict):
            continue
        for name in list(s["properties"]):
            if SENSITIVE_PROP.search(name) or (TOKEN_PROP.match(name) and not token_ok):
                del s["properties"][name]
                if isinstance(s.get("required"), list) and name in s["required"]:
                    s["required"].remove(name)
                actions.append(f"Removed sensitive property '{name}' from response schema ({path})")
        done.add(id(s))


def _harden_request_schema(ctx: _Ctx, schema: dict, done: set, actions: list, path: str, allow_privileged: bool) -> None:
    for s in _targets(ctx, schema):
        if id(s) in done:
            continue
        done.add(id(s))
        props = s.get("properties")
        if not isinstance(props, dict):
            continue
        if not allow_privileged:
            for name in list(props):
                if PRIVILEGED_PROP.match(name):
                    del props[name]
                    if isinstance(s.get("required"), list) and name in s["required"]:
                        s["required"].remove(name)
                    actions.append(f"Removed privileged property '{name}' from request schema ({path}) - set it server-side")
        if s.get("type") == "object" and s.get("additionalProperties", True) is not False:
            s["additionalProperties"] = False
            actions.append(f"Set additionalProperties: false on request object ({path})")
        for name, sub in props.items():
            sub = ctx.resolve(sub)
            if SENSITIVE_PROP.search(name):
                sub["writeOnly"] = True
            if sub.get("type") == "string" and not any(k in sub for k in ("maxLength", "enum", "format", "pattern")) and not sub.get("readOnly"):
                sub["maxLength"] = 255
            if URL_NAME.search(name) and sub.get("type") == "string" and "pattern" not in sub:
                sub.update({"format": "uri", "pattern": "^https://"})


def _schema_props(ctx: "_Ctx", schema: Any, max_props: int = 20) -> list[dict]:
    """Flatten a (possibly $ref'd) JSON-schema object's own properties into a compact, constraint-bearing list:
    name, type, format, required, enum, and numeric/string constraints - the actual parameter/body constraints
    an auditor needs, not just a bag of field names."""
    s = ctx.resolve(schema)
    required = set(s.get("required") or [])
    out = []
    for name, sub in list((s.get("properties") or {}).items())[:max_props]:
        sub = ctx.resolve(sub)
        out.append({k: v for k, v in {
            "name": name, "type": sub.get("type"), "format": sub.get("format"), "required": name in required,
            "enum": sub.get("enum"), "minimum": sub.get("minimum"), "maximum": sub.get("maximum"),
            "minLength": sub.get("minLength"), "maxLength": sub.get("maxLength"), "pattern": sub.get("pattern"),
        }.items() if v is not None and v is not False})
    return out


def build_rich_operation_context(spec: dict, ctx: Optional["_Ctx"] = None, max_ops: int = 30) -> dict[str, Any]:
    """Rich, raw structural context for the AI prompt: full endpoint parameter/body-schema constraints, the
    real declared auth security schemes, and the exact BOLA/IDOR-candidate object-id paths - grounding the
    model in THIS spec's actual schemas instead of just path/method/operationId names."""
    ctx = ctx or _Ctx(spec)
    schemes = ctx.scheme_defs()
    security_schemes = [{"name": n, "type": s.get("type"), "scheme": s.get("scheme"), "bearerFormat": s.get("bearerFormat"),
                         "in": s.get("in"), "flows": list((s.get("flows") or {}).keys()) if s.get("flows") else None}
                        for n, s in schemes.items()]
    operations, object_id_paths = [], []
    for path, method, op, item in list(ctx.operations())[:max_ops]:
        params = ctx.params(item, op)
        id_params = [p["name"] for p in params if p.get("in") == "path" and ID_NAME.search(p.get("name", ""))]
        req_schemas = ctx.request_schemas(op)
        resp_schemas = ctx.response_schemas(op)
        operations.append({
            "method": method.upper(), "path": path, "operationId": op.get("operationId"), "secured": ctx.is_secured(op),
            "parameters": [{"name": p.get("name"), "in": p.get("in"), "required": p.get("required", False),
                           "type": (ctx.resolve(p.get("schema", p)) or {}).get("type"),
                           "format": (ctx.resolve(p.get("schema", p)) or {}).get("format")} for p in params[:15]],
            "request_body_schema": _schema_props(ctx, req_schemas[0]) if req_schemas else [],
            "response_schema": _schema_props(ctx, resp_schemas[0][1]) if resp_schemas else [],
        })
        if id_params:
            object_id_paths.append({"method": method.upper(), "path": path, "id_params": id_params, "secured": ctx.is_secured(op),
                                    "documents_403_or_404": any(c in (op.get("responses") or {}) for c in ("403", "404"))})
    return {"security_schemes": security_schemes, "operations": operations, "object_id_paths": object_id_paths}


# --------------------------------------------------------------------------- AI threat & business-logic report
AI_THREAT_SYSTEM = (
    "You are a senior application security architect reviewing an OpenAPI/Swagger specification (and, if provided, artifacts collected from the "
    "live website that serves it: forms, script endpoints, headers, cookies). You are given findings already flagged by a deterministic OWASP API "
    "Security Top 10 auditor, PLUS full structural context extracted directly from the spec: `operations` (every endpoint's full parameter list "
    "with type/format/required constraints, AND its request/response body schema properties with their exact constraints - type, enum, "
    "min/maxLength, pattern), `security_schemes` (the spec's actual declared auth schemes - OAuth2/bearer JWT/apiKey - with their type/scheme/flows), "
    "and `object_id_paths_bola_candidates` (the exact paths whose path parameter is an object identifier, e.g. {id}/{userId}, with whether that "
    "operation is secured and whether it documents 403/404 - the precise BOLA/IDOR candidates in this spec). Use these EXACT paths, parameter "
    "names, and constraints when describing a risk - never say 'an endpoint' when you have the real method+path. Go BEYOND the generic OWASP checklist: identify concrete BUSINESS-LOGIC risks "
    "specific to THIS API's actual resources and operations (e.g. 'a customer could change order.user_id to access another customer's order', "
    "'the /transfer endpoint has no idempotency key so retries could double-spend'), and how an attacker would realistically chain the listed "
    "findings into an end-to-end exploit. Reply with ONE JSON object with keys: "
    "summary (string: a specific, site/spec-tailored diagnosis, not generic advice), "
    "business_logic_risks (array of short strings, each a concrete scenario tied to an actual path/field from the spec), "
    "attack_narrative (string: how findings chain together), priority_fixes (array of short imperative strings, ordered by priority), "
    "confidence (low|medium|high). Never invent paths, fields or endpoints that are not in the data given."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def _offline_threat_report(report: dict, spec: dict) -> dict[str, Any]:
    findings = report["findings"]
    top = sorted(findings, key=lambda f: -SEVERITY_WEIGHT[f["severity"]])[:6]
    kev = report.get("kev_matches") or []
    risks = [f"{f['method']} {f['path']}: {f['title']}" for f in top if f.get("path")]
    narrative = (f"Offline rule-based synthesis (no AI key configured): {report['summary']['total']} finding(s), score {report['score']} "
                f"({report['grade']}). Highest-priority: " + "; ".join(f"{f['method']} {f['path']} - {f['title']}" for f in top[:3]) + ". "
                + ("Add a Gemini/Groq API key for a tailored business-logic and attack-chain narrative." if top else ""))
    fixes = [f["fix"] for f in top]
    if kev:
        fixes.append(f"{len(kev)} related CVE(s) are in the CISA KEV catalog (actively exploited): " + ", ".join(m["cve_id"] for m in kev[:5]))
    dashboard = default_extended(severity_counts_from(findings), [f["title"] for f in findings], len(kev))
    return {"ai_used": False, "summary": narrative, "business_logic_risks": risks or ["No specific business-logic risk pattern detected by the offline engine."],
            "attack_narrative": narrative, "priority_fixes": fixes or ["No findings."], "confidence": "low",
            "meta": {"provider": "offline", "model": "template"}, "kev_matches": kev, "dashboard": dashboard}


def ai_threat_report(report: dict, spec: dict, engine: Any = None, provider: str = "auto", site_artifacts: Optional[dict] = None) -> dict[str, Any]:
    """Bespoke, spec-specific business-logic & attack-chain report (Gemini 2.5 Flash -> Groq -> deterministic fallback)."""
    if engine is not None and provider != "offline":
        rich = build_rich_operation_context(spec)
        payload = {"title": report["title"], "score": report["score"], "grade": report["grade"],
                  "findings": [{k: f[k] for k in ("rule", "category", "severity", "title", "path", "method")} for f in report["findings"]][:30],
                  "operations": rich["operations"], "security_schemes": rich["security_schemes"],
                  "object_id_paths_bola_candidates": rich["object_id_paths"]}
        if site_artifacts:
            payload["site_artifacts"] = site_artifacts
        prompt = json.dumps(payload, default=str)[:28000] + kev_prompt_block(report.get("kev_matches") or [])
        try:
            data, meta = engine.complete_json(AI_THREAT_SYSTEM, prompt, provider)
        except Exception as exc:
            data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
        if data and isinstance(data.get("summary"), str) and data["summary"].strip():
            fallback_dash = default_extended(severity_counts_from(report["findings"]), [f["title"] for f in report["findings"]], len(report.get("kev_matches") or []))
            return {"ai_used": True, "summary": data["summary"], "business_logic_risks": [str(x) for x in data.get("business_logic_risks", [])][:20],
                    "attack_narrative": data.get("attack_narrative", ""), "priority_fixes": [str(x) for x in data.get("priority_fixes", [])][:20],
                    "confidence": data.get("confidence", "medium"), "meta": meta, "kev_matches": report.get("kev_matches") or [],
                    "dashboard": parse_extended(data.get("dashboard"), fallback_dash), **extract_ar_fields(data)}
    return _offline_threat_report(report, spec)
