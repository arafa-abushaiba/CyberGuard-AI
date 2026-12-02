"""
Static Application Security Testing (SAST) for Python source.

Engine: Python's ``ast`` module with import-alias resolution and a light
intra-function taint analysis (sources -> sanitizers -> sinks).  100% pure Python:
no Semgrep or any other external scanner is used or required.

Output: SARIF 2.1.0 JSON with exact line/column regions.

Rule families
    CG-SQLI-001   SQL injection                       (CWE-89)
    CG-CMDI-001   OS command injection                (CWE-78)
    CG-CMDI-002   Dynamic code execution eval/exec    (CWE-95)
    CG-SECRET-001 Hardcoded credentials / API keys    (CWE-798)
    CG-DESER-001  Unsafe deserialization              (CWE-502)
    CG-PATH-001   Path traversal / zip-slip           (CWE-22)
    CG-BAC-001    Missing authentication on sensitive route (CWE-306)
    CG-BAC-002    IDOR / missing ownership check      (CWE-639)
    CG-BAC-003    JWT signature verification disabled (CWE-347)
    CG-BAC-004    Wildcard CORS with credentials      (CWE-942)
    CG-CFG-001    Debug mode enabled                  (CWE-489)
    CG-CFG-002    TLS certificate verification disabled (CWE-295)

Suppress a finding with ``# nosec`` or ``# cyberguard: ignore`` on the same line.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

TOOL_NAME = "CyberGuard-SAST"
TOOL_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "site-packages", ".tox", "build", "dist", ".pytest_cache", ".mypy_cache"}
MAX_FILE_BYTES = 2_000_000


# --------------------------------------------------------------------------- #
# Rule catalogue
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    description: str
    cwe: str
    cvss: float          # SARIF "security-severity"
    help: str
    owasp: str = ""


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("CG-SQLI-001", "SqlInjection", "SQL injection",
         "A SQL statement is built with string formatting/concatenation instead of bound parameters.",
         "CWE-89", 9.0, "Use parameterized queries (cursor.execute(sql, params)) or an ORM; never interpolate values into SQL text.", "A03:2021-Injection"),
    Rule("CG-CMDI-001", "OsCommandInjection", "OS command injection",
         "A shell command is built from non-constant data or executed through a shell.",
         "CWE-78", 9.5, "Pass an argument list to subprocess.run([...]) with shell=False and validate/allow-list inputs; use shlex.quote if a shell is unavoidable.", "A03:2021-Injection"),
    Rule("CG-CMDI-002", "DynamicCodeExecution", "Dynamic code execution",
         "eval/exec/compile is called on non-constant input.",
         "CWE-95", 9.0, "Remove eval/exec; use ast.literal_eval for literals or an explicit dispatch table.", "A03:2021-Injection"),
    Rule("CG-SECRET-001", "HardcodedSecret", "Hardcoded credential or secret",
         "A password, token or API key is embedded in source code.",
         "CWE-798", 7.5, "Load secrets from environment variables or a secrets manager and rotate the exposed value.", "A07:2021-Identification and Authentication Failures"),
    Rule("CG-DESER-001", "UnsafeDeserialization", "Unsafe deserialization",
         "Untrusted data may be deserialized with a loader that can execute arbitrary code.",
         "CWE-502", 9.0, "Use json or yaml.safe_load; never unpickle untrusted data; sign/verify serialized blobs.", "A08:2021-Software and Data Integrity Failures"),
    Rule("CG-PATH-001", "PathTraversal", "Path traversal",
         "A filesystem path is built from user-controlled input without normalisation and containment checks.",
         "CWE-22", 7.5, "Use werkzeug.utils.secure_filename / os.path.basename, then resolve and verify the path stays inside the allowed base directory.", "A01:2021-Broken Access Control"),
    Rule("CG-BAC-001", "MissingAuthentication", "Sensitive route without authentication",
         "A sensitive HTTP route has no visible authentication or authorization control.",
         "CWE-306", 8.0, "Protect the route with an authentication decorator / FastAPI Depends(...) and enforce role checks.", "A01:2021-Broken Access Control"),
    Rule("CG-BAC-002", "InsecureDirectObjectReference", "IDOR / missing ownership check",
         "A route looks up an object by a client-supplied identifier without comparing it to the authenticated principal.",
         "CWE-639", 7.0, "Resolve the current user and verify ownership/permission for the requested object before returning or changing it.", "A01:2021-Broken Access Control"),
    Rule("CG-BAC-003", "JwtVerificationDisabled", "JWT signature verification disabled",
         "A JWT is decoded without verifying its signature (or with the 'none' algorithm).",
         "CWE-347", 9.0, "Always verify signatures with a fixed algorithm allow-list, e.g. jwt.decode(token, key, algorithms=['HS256']).", "A01:2021-Broken Access Control"),
    Rule("CG-BAC-004", "WildcardCorsWithCredentials", "Wildcard CORS with credentials",
         "CORS allows every origin together with credentials.",
         "CWE-942", 6.5, "List explicit trusted origins when allow_credentials is enabled.", "A05:2021-Security Misconfiguration"),
    Rule("CG-CFG-001", "DebugModeEnabled", "Debug mode enabled",
         "The web framework is started with debug=True, exposing an interactive debugger.",
         "CWE-489", 5.5, "Disable debug mode outside local development; drive it from configuration.", "A05:2021-Security Misconfiguration"),
    Rule("CG-CFG-002", "TlsVerificationDisabled", "TLS certificate verification disabled",
         "An HTTP client call disables certificate verification.",
         "CWE-295", 5.9, "Remove verify=False; supply a CA bundle path if a custom CA is needed.", "A02:2021-Cryptographic Failures"),
]}


@dataclass
class Finding:
    rule_id: str
    line: int
    col: int
    end_line: int
    end_col: int
    message: str
    snippet: str
    file: str = "<string>"
    severity_score: Optional[float] = None
    tainted: bool = False
    suppressed: bool = False
    engine: str = "cyberguard-ast"
    extra: dict = field(default_factory=dict)   # machine-readable hints for the auto-remediation engine

    @property
    def level(self) -> str:
        s = self.severity_score if self.severity_score is not None else RULES[self.rule_id].cvss
        return "error" if s >= 7.0 else ("warning" if s >= 4.0 else "note")

    def to_dict(self) -> dict:
        r = RULES.get(self.rule_id)
        return {
            "rule_id": self.rule_id, "title": r.title if r else self.rule_id, "cwe": r.cwe if r else None,
            "level": self.level, "file": self.file, "line": self.line, "column": self.col,
            "end_line": self.end_line, "end_column": self.end_col, "message": self.message,
            "snippet": self.snippet, "tainted_input": self.tainted, "engine": self.engine,
            "suppressed": self.suppressed, "extra": self.extra,
        }


# --------------------------------------------------------------------------- #
# Detection constants
# --------------------------------------------------------------------------- #
SECRET_NAME = re.compile(r"(?i)(pass(word|wd|phrase)?|secret|api[_-]?key|apikey|auth[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential|(?<![a-z])token(?![a-z]))")
SECRET_NAME_NEG = re.compile(r"(?i)(_env|_name|_url|_uri|_file|_path|_header|_field|_type|_label|_prompt|_hint|_regex|_pattern|_endpoint|_expires?|_ttl|_length|_dir|_var|_placeholder|_policy|_count|_bytes|_hash(ed)?$|_algorithm|_alg$|_scheme)")
PLACEHOLDER = re.compile(r"(?i)^(\s*|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|x{3,}|\*{3,}|your[_ -].*|example.*|todo|none|null|changeme_?here|insert.*|replace.*|dummy|test)$")
ENV_NAME_LIKE = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")
SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
]

SQL_EXEC_ATTRS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "read_sql_table"}
SQL_EXEC_FUNCS = {"sqlalchemy.text", "sqlalchemy.sql.text", "pandas.read_sql", "pandas.read_sql_query"}
SQL_KEYWORD = re.compile(r"(?i)\b(select|insert|update|delete|drop|create|alter|union|where|from)\b")

OS_CMD_FUNCS = {"os.system", "os.popen", "os.popen2", "os.popen3", "commands.getoutput", "commands.getstatusoutput",
                "subprocess.getoutput", "subprocess.getstatusoutput", "os.startfile"}
SUBPROCESS_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
CODE_EXEC_FUNCS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}

DESER_FUNCS = {"pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads", "_pickle.load", "_pickle.loads",
               "marshal.load", "marshal.loads", "shelve.open", "dill.load", "dill.loads", "jsonpickle.decode",
               "pandas.read_pickle", "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"}
YAML_LOAD = {"yaml.load", "yaml.load_all"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader"}

TAINT_SOURCE_PREFIXES = ("request.", "flask.request.", "sys.argv", "self.request.")
TAINT_SOURCE_CALLS = {"input", "builtins.input", "raw_input", "sys.stdin.read", "sys.stdin.readline"}
SANITIZER_NAME = re.compile(r"(?i)(safe_filename|safe_path|secure_filename|sanitize|validate_path|escape_path)$")
SANITIZERS = {"os.path.basename", "werkzeug.utils.secure_filename", "secure_filename", "shlex.quote", "pipes.quote",
              "int", "float", "bool", "uuid.UUID", "len", "html.escape", "re.escape", "pathlib.PurePath.name"}
PATH_SINKS = {"open", "io.open", "builtins.open", "os.path.join", "os.remove", "os.unlink", "os.rmdir", "os.removedirs",
              "os.listdir", "os.scandir", "os.walk", "os.rename", "os.makedirs", "os.mkdir", "shutil.copy", "shutil.copyfile",
              "shutil.copy2", "shutil.move", "shutil.rmtree", "pathlib.Path", "pathlib.PurePath", "Path",
              "flask.send_file", "send_file", "flask.send_from_directory", "send_from_directory", "fastapi.responses.FileResponse", "FileResponse"}

ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "api_route", "head", "options"}
HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options"}
AUTH_NAME = re.compile(r"(?i)(login_required|jwt_required|auth|permission|require|roles?_?required|authenticated|admin_required|protect|token_required|verify_token|get_current|current_user|security|oauth|bearer|api_key_header)")
IDENTITY_REF = re.compile(r"(?i)(current_user|get_jwt_identity|get_current_user|request\.user|g\.user|session|identity|principal|token_payload|auth_user|authenticated_user|owner|\buser_id\s*==|== *user\b|check_permission|has_permission|authorize|is_owner|can_access)")
SENSITIVE_ROUTE = re.compile(r"(?i)(admin|delete|remove|manage|internal|debug|export|promote|grant|role|users?\b|/users|secret|backup|reset|impersonate)")
PUBLIC_ROUTE = re.compile(r"(?i)(login|logout|register|signup|sign_up|health|ping|status|token|public|docs|openapi|static|index|home|callback|webhook|favicon|robots)")
ID_PARAM = re.compile(r"(?i)(^id$|_id$|^uid$|^uuid$|_uuid$|^pk$|_pk$)")


def _suppressed_lines(source: str) -> set[int]:
    out = set()
    for i, line in enumerate(source.splitlines(), 1):
        if re.search(r"#\s*(nosec|cyberguard:\s*ignore)", line, re.I):
            out.add(i)
    return out


def _redact(value: str) -> str:
    return (value[:3] + "***") if len(value) > 6 else "***"


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #
class _Scope:
    def __init__(self, parent: Optional["_Scope"] = None):
        self.parent = parent
        self.tainted: set[str] = set()
        self.dynamic_sql: set[str] = set()      # names holding dynamically built strings
        self.sql_like: set[str] = set()         # names assigned a constant string that looks like SQL
        self.path_guard = False

    def is_tainted_name(self, n: str) -> bool:
        s: Optional[_Scope] = self
        while s:
            if n in s.tainted:
                return True
            s = s.parent
        return False

    def is_dynamic_name(self, n: str) -> bool:
        s: Optional[_Scope] = self
        while s:
            if n in s.dynamic_sql:
                return True
            s = s.parent
        return False

    def guarded(self) -> bool:
        s: Optional[_Scope] = self
        while s:
            if s.path_guard:
                return True
            s = s.parent
        return False


class PythonAnalyzer(ast.NodeVisitor):
    def __init__(self, source: str, filename: str = "<string>"):
        self.source = source
        self.lines = source.splitlines()
        self.filename = filename
        self.findings: list[Finding] = []
        self.aliases: dict[str, str] = {}
        self.scope = _Scope()
        self._suppress = _suppressed_lines(source)
        self._seen: set[tuple] = set()
        self.route_facts: dict[str, dict] = {}   # per-route security facts (used by the formal verifier)

    # ---- helpers ----------------------------------------------------------
    def _snippet(self, node: ast.AST) -> str:
        ln = getattr(node, "lineno", 1)
        return self.lines[ln - 1].strip() if 0 < ln <= len(self.lines) else ""

    def add(self, rule_id: str, node: ast.AST, message: str, tainted: bool = False,
            score: Optional[float] = None, snippet: Optional[str] = None, extra: Optional[dict] = None) -> None:
        line = getattr(node, "lineno", 1)
        key = (rule_id, line)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(
            rule_id=rule_id, line=line, col=getattr(node, "col_offset", 0) + 1,
            end_line=getattr(node, "end_lineno", line) or line,
            end_col=(getattr(node, "end_col_offset", 0) or 0) + 1,
            message=message, snippet=snippet if snippet is not None else self._snippet(node),
            file=self.filename, severity_score=score, tainted=tainted, suppressed=line in self._suppress,
            extra=extra or {}))

    def dotted(self, node: ast.AST) -> Optional[str]:
        """Resolve a Name/Attribute chain to a fully-qualified dotted name using import aliases."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        if isinstance(node, ast.Call):  # e.g. tarfile.open(x).extractall -> "tarfile.open().extractall"
            inner = self.dotted(node.func)
            if inner:
                return ".".join([inner + "()", *reversed(parts)])
        return None

    def call_name(self, node: ast.Call) -> Optional[str]:
        return self.dotted(node.func)

    def raw_dotted(self, node: ast.AST) -> Optional[str]:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return ".".join(reversed(parts))
        return None

    # ---- taint ------------------------------------------------------------
    def is_tainted(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return self.scope.is_tainted_name(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            name = self.dotted(node) if isinstance(node, ast.Attribute) else self.dotted(node.value)
            if name and (name.startswith(TAINT_SOURCE_PREFIXES) or name in ("sys.argv",)):
                return True
            raw = self.raw_dotted(node if isinstance(node, ast.Attribute) else node.value)
            if raw and raw.startswith(("request.", "self.request.")):
                return True
            return self.is_tainted(node.value)
        if isinstance(node, ast.Call):
            name = self.call_name(node) or ""
            raw = self.raw_dotted(node.func) or ""
            if name in SANITIZERS or raw in SANITIZERS or SANITIZER_NAME.search(raw or name):
                return False
            if name in TAINT_SOURCE_CALLS or raw in TAINT_SOURCE_CALLS or raw.startswith(("request.", "flask.request.")) \
                    or name.startswith(TAINT_SOURCE_PREFIXES):
                return True
            if isinstance(node.func, ast.Attribute) and self.is_tainted(node.func.value):
                return True
            return any(self.is_tainted(a) for a in node.args) or any(self.is_tainted(k.value) for k in node.keywords)
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) and self.is_tainted(v.value) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return self.is_tainted(node.value)
        if isinstance(node, ast.BinOp):
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.is_tainted(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.is_tainted(v) for v in node.values if v is not None)
        if isinstance(node, ast.IfExp):
            return self.is_tainted(node.body) or self.is_tainted(node.orelse)
        if isinstance(node, ast.Starred):
            return self.is_tainted(node.value)
        return False

    def tainted_leaves(self, node: Optional[ast.AST]) -> list[ast.AST]:
        """Smallest tainted sub-expressions (used by the auto-remediation engine to wrap them)."""
        if node is None or not self.is_tainted(node):
            return []
        if isinstance(node, ast.Name):
            return [node]
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            name = self.raw_dotted(node if isinstance(node, ast.Attribute) else node.value) or ""
            if name.startswith(("request.", "self.request.", "sys.argv")):
                return [node]
            return self.tainted_leaves(node.value)
        if isinstance(node, ast.Call):
            raw = self.raw_dotted(node.func) or ""
            if raw in TAINT_SOURCE_CALLS or raw.startswith(("request.", "flask.request.")):
                return [node]
            kids = [*node.args, *[k.value for k in node.keywords]]
            if isinstance(node.func, ast.Attribute):
                kids.append(node.func.value)
            return [lf for k in kids for lf in self.tainted_leaves(k)]
        if isinstance(node, ast.JoinedStr):
            return [lf for v in node.values if isinstance(v, ast.FormattedValue) for lf in self.tainted_leaves(v.value)]
        return [lf for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr) for lf in self.tainted_leaves(c)]

    def is_dynamic_string(self, node: Optional[ast.AST]) -> bool:
        """True if the expression builds a string from non-constant parts."""
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return self.scope.is_dynamic_name(node.id)
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Mod):
                return isinstance(node.left, (ast.Constant, ast.JoinedStr)) and not isinstance(node.right, ast.Constant)
            if isinstance(node.op, ast.Add):
                def strish(n: ast.AST) -> bool:
                    return (isinstance(n, ast.Constant) and isinstance(n.value, str)) or isinstance(n, ast.JoinedStr) or self.is_dynamic_string(n)
                const_side = lambda n: isinstance(n, ast.Constant) and isinstance(n.value, str)
                return (strish(node.left) or strish(node.right)) and not (const_side(node.left) and const_side(node.right))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "format" and isinstance(node.func.value, (ast.Constant, ast.JoinedStr)):
                return bool(node.args or node.keywords)
            if node.func.attr == "join":
                return not all(isinstance(a, ast.Constant) for a in (node.args[0].elts if node.args and isinstance(node.args[0], (ast.List, ast.Tuple)) else [None]))
        return False

    # ---- visiting ---------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.generic_visit(node)

    def _is_route(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Call]:
        out = []
        for d in fn.decorator_list:
            if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ROUTE_METHODS:
                out.append(d)
        return out

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        routes = self._is_route(node)
        for d in node.decorator_list:
            self.visit(d)
        scope = _Scope(self.scope)
        params = [a.arg for a in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]]
        if routes:
            for p in params:
                if p not in ("self", "cls", "request", "response", "db", "session", "background_tasks"):
                    scope.tainted.add(p)
        scope.path_guard = self._has_path_guard(node)
        prev, self.scope = self.scope, scope
        try:
            if routes:
                self._check_route(node, routes)
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self.scope = prev

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _has_path_guard(self, fn: ast.AST) -> bool:
        has_norm = has_check = False
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                nm = self.call_name(n) or ""
                if nm in ("os.path.commonpath", "os.path.commonprefix") or (isinstance(n.func, ast.Attribute) and n.func.attr == "is_relative_to"):
                    return True
                if nm in ("os.path.realpath", "os.path.abspath") or (isinstance(n.func, ast.Attribute) and n.func.attr == "resolve"):
                    has_norm = True
                if isinstance(n.func, ast.Attribute) and n.func.attr == "startswith":
                    has_check = True
        return has_norm and has_check

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        self._record_assignment(node.targets, node.value, node)
        self._check_secret_assign(node.targets, node.value, node)
        for t in node.targets:
            self.visit(t)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
            self._record_assignment([node.target], node.value, node)
            self._check_secret_assign([node.target], node.value, node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            n = node.target.id
            if self.is_tainted(node.value):
                self.scope.tainted.add(n)
            if isinstance(node.op, ast.Add) and not isinstance(node.value, ast.Constant):
                # `q = "SELECT ..."; q += user_value`  or  `q += f"..."`  makes q a dynamic string
                if n in self.scope.sql_like or self.scope.is_dynamic_name(n) or self.is_dynamic_string(node.value):
                    self.scope.dynamic_sql.add(n)

    def _record_assignment(self, targets: list[ast.expr], value: ast.expr, node: ast.AST) -> None:
        tainted = self.is_tainted(value)
        dyn = self.is_dynamic_string(value)
        for t in targets:
            for name in self._names(t):
                if tainted:
                    self.scope.tainted.add(name)
                else:
                    self.scope.tainted.discard(name)
                if dyn:
                    self.scope.dynamic_sql.add(name)
                else:
                    self.scope.dynamic_sql.discard(name)
                if isinstance(value, ast.Constant) and isinstance(value.value, str) and SQL_KEYWORD.search(value.value):
                    self.scope.sql_like.add(name)
                else:
                    self.scope.sql_like.discard(name)

    @staticmethod
    def _names(t: ast.AST) -> Iterable[str]:
        if isinstance(t, ast.Name):
            yield t.id
        elif isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                yield from PythonAnalyzer._names(e)

    def visit_For(self, node: ast.For) -> None:
        if self.is_tainted(node.iter):
            for n in self._names(node.target):
                self.scope.tainted.add(n)
        self.generic_visit(node)

    # ---- secrets ----------------------------------------------------------
    def _secret_value_ok(self, v: object) -> bool:
        return isinstance(v, str) and len(v) >= 4 and not PLACEHOLDER.match(v) and not ENV_NAME_LIKE.match(v)

    def _name_is_secret(self, name: str) -> bool:
        return bool(SECRET_NAME.search(name)) and not SECRET_NAME_NEG.search(name)

    def _check_secret_assign(self, targets: list[ast.expr], value: ast.expr, node: ast.AST) -> None:
        if not (isinstance(value, ast.Constant) and self._secret_value_ok(value.value)):
            return
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else (t.attr if isinstance(t, ast.Attribute) else
                    (t.slice.value if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str) else None))
            if name and self._name_is_secret(name):
                self.add("CG-SECRET-001", node, f"Hardcoded credential assigned to '{name}' (value {_redact(value.value)})",
                         snippet=self._snippet(node).replace(value.value, _redact(value.value)))
                return

    def visit_Dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and isinstance(v, ast.Constant) \
                    and self._secret_value_ok(v.value) and self._name_is_secret(k.value):
                self.add("CG-SECRET-001", v, f"Hardcoded credential in dict key '{k.value}' (value {_redact(v.value)})",
                         snippet=self._snippet(v).replace(v.value, _redact(v.value)))
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if all(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            operands = [node.left, *node.comparators]
            consts = [o for o in operands if isinstance(o, ast.Constant) and self._secret_value_ok(o.value)]
            names = [o for o in operands if isinstance(o, (ast.Name, ast.Attribute)) and
                     self._name_is_secret(o.id if isinstance(o, ast.Name) else o.attr)]
            if consts and names:
                c = consts[0]
                self.add("CG-SECRET-001", node, "Credential compared against a hardcoded literal (value %s)" % _redact(c.value),
                         snippet=self._snippet(node).replace(c.value, _redact(c.value)))
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and len(node.value) >= 16:
            for label, rx in SECRET_PATTERNS:
                m = rx.search(node.value)
                if m:
                    self.add("CG-SECRET-001", node, f"{label} embedded in source ({_redact(m.group(0))})",
                             score=9.0, snippet=self._snippet(node).replace(m.group(0), _redact(m.group(0))))
                    break

    # ---- calls ------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        name = self.call_name(node) or ""
        raw = self.raw_dotted(node.func) or ""
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
        first = node.args[0] if node.args else None
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        # -- secrets in keyword arguments:  connect(password="hunter2")
        for k, v in kw.items():
            if isinstance(v, ast.Constant) and self._secret_value_ok(v.value) and self._name_is_secret(k):
                self.add("CG-SECRET-001", v, f"Hardcoded credential passed as '{k}=' (value {_redact(v.value)})",
                         snippet=self._snippet(v).replace(v.value, _redact(v.value)))

        # -- SQL injection
        if (attr in SQL_EXEC_ATTRS or name in SQL_EXEC_FUNCS):
            q = first if first is not None else kw.get("sql") or kw.get("query")
            if q is not None and self.is_dynamic_string(q):
                t = self.is_tainted(q)
                self.add("CG-SQLI-001", node, "SQL query built with string formatting/concatenation"
                         + (" from user-controlled input" if t else "") + "; use bound parameters", tainted=t, score=9.8 if t else 8.2)

        # -- command injection
        if name in OS_CMD_FUNCS or raw in OS_CMD_FUNCS:
            if first is not None and not isinstance(first, ast.Constant):
                t = self.is_tainted(first)
                self.add("CG-CMDI-001", node, f"{name or raw}() executes a non-constant command string"
                         + (" built from user input" if t else ""), tainted=t, score=9.8 if t else 8.0)
        elif name in SUBPROCESS_FUNCS:
            shell = kw.get("shell")
            if isinstance(shell, ast.Constant) and shell.value is True and first is not None and not isinstance(first, ast.Constant):
                t = self.is_tainted(first)
                dyn = self.is_dynamic_string(first)
                self.add("CG-CMDI-001", node, f"{name}(..., shell=True) with a non-constant command"
                         + (" built from user input" if t else ""), tainted=t, score=9.8 if t else (8.8 if dyn else 6.5))
        elif name in CODE_EXEC_FUNCS or raw in ("eval", "exec"):
            if first is not None and not isinstance(first, ast.Constant):
                t = self.is_tainted(first)
                self.add("CG-CMDI-002", node, f"{raw or name}() on non-constant input" + (" from user input" if t else ""),
                         tainted=t, score=9.8 if t else 7.5)

        # -- unsafe deserialization
        if name in DESER_FUNCS:
            t = self.is_tainted(first)
            self.add("CG-DESER-001", node, f"{name}() can execute arbitrary code when given untrusted data", tainted=t, score=9.8 if t else 8.1)
        elif name in YAML_LOAD:
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            lname = (self.raw_dotted(loader) or "").split(".")[-1] if loader is not None else ""
            if lname not in SAFE_YAML_LOADERS:
                t = self.is_tainted(first)
                self.add("CG-DESER-001", node, "yaml.load() without SafeLoader allows arbitrary object construction", tainted=t, score=9.8 if t else 8.1)
        elif name == "numpy.load" and isinstance(kw.get("allow_pickle"), ast.Constant) and kw["allow_pickle"].value is True:
            self.add("CG-DESER-001", node, "numpy.load(allow_pickle=True) unpickles arbitrary objects", tainted=self.is_tainted(first), score=8.1)
        elif name == "torch.load" and not (isinstance(kw.get("weights_only"), ast.Constant) and kw["weights_only"].value is True):
            self.add("CG-DESER-001", node, "torch.load() without weights_only=True unpickles arbitrary objects", tainted=self.is_tainted(first), score=7.8)

        # -- path traversal
        if (name in PATH_SINKS or raw in PATH_SINKS) and not self.scope.guarded():
            args = [*node.args, *kw.values()]
            if any(self.is_tainted(a) for a in args):
                leaves = [lf for a in args for lf in self.tainted_leaves(a)]
                self.add("CG-PATH-001", node, f"{raw or name}() receives user-controlled path data without containment check", tainted=True,
                         extra={"sink": raw or name, "leaves": [(lf.lineno, lf.col_offset, lf.end_lineno, lf.end_col_offset) for lf in leaves]})
        if attr == "extractall" and "filter" not in kw and not self.scope.guarded():
            recv = self.dotted(node.func.value) if isinstance(node.func, ast.Attribute) else ""
            if recv and any(x in recv for x in ("tarfile", "zipfile", "ZipFile", "TarFile")) or (recv or "") in ("tar", "zf", "zip", "z", "archive"):
                self.add("CG-PATH-001", node, "extractall() on an archive without member path validation (zip-slip)", score=7.0)

        # -- JWT
        if name in ("jwt.decode", "jose.jwt.decode", "jwt.api_jwt.decode"):
            opts = kw.get("options")
            vsig_off = isinstance(opts, ast.Dict) and any(
                isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False
                for k, v in zip(opts.keys, opts.values))
            verify_off = isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False
            algs = kw.get("algorithms")
            none_alg = isinstance(algs, (ast.List, ast.Tuple)) and any(isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in algs.elts)
            if vsig_off or verify_off or none_alg:
                self.add("CG-BAC-003", node, "JWT decoded without signature verification", score=9.1)

        # -- CORS wildcard + credentials
        if attr == "add_middleware" or name.endswith("CORS") or name.endswith("CORSMiddleware") or name == "flask_cors.CORS":
            opts = kw if attr != "add_middleware" else kw
            origins = opts.get("allow_origins") or opts.get("origins")
            creds = opts.get("allow_credentials") or opts.get("supports_credentials")
            star = (isinstance(origins, (ast.List, ast.Tuple)) and any(isinstance(e, ast.Constant) and e.value == "*" for e in origins.elts)) or \
                   (isinstance(origins, ast.Constant) and origins.value == "*")
            if star and isinstance(creds, ast.Constant) and creds.value is True:
                self.add("CG-BAC-004", node, "CORS allows all origins together with credentials")

        # -- debug / tls
        if attr == "run" and isinstance(kw.get("debug"), ast.Constant) and kw["debug"].value is True:
            self.add("CG-CFG-001", node, "Application started with debug=True")
        if name.startswith(("requests.", "httpx.")) and isinstance(kw.get("verify"), ast.Constant) and kw["verify"].value is False:
            self.add("CG-CFG-002", node, f"{name}() called with verify=False")

        self.generic_visit(node)

    # ---- access control ---------------------------------------------------
    def _route_info(self, deco: ast.Call) -> tuple[str, set[str]]:
        path = ""
        if deco.args and isinstance(deco.args[0], ast.Constant) and isinstance(deco.args[0].value, str):
            path = deco.args[0].value
        for k in deco.keywords:
            if k.arg in ("path", "rule") and isinstance(k.value, ast.Constant):
                path = str(k.value.value)
        methods: set[str] = set()
        attr = deco.func.attr  # type: ignore[attr-defined]
        if attr in HTTP_VERBS:
            methods.add(attr.upper())
        else:
            for k in deco.keywords:
                if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple, ast.Set)):
                    methods |= {str(e.value).upper() for e in k.value.elts if isinstance(e, ast.Constant)}
            methods = methods or {"GET"}
        return path, methods

    def _has_auth(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, routes: list[ast.Call]) -> bool:
        for d in fn.decorator_list:
            if isinstance(d, ast.Call) and d in routes:
                for k in d.keywords:  # FastAPI dependencies=[Depends(...)]
                    if k.arg == "dependencies":
                        return True
                continue
            target = d.func if isinstance(d, ast.Call) else d
            nm = self.raw_dotted(target) or ""
            if AUTH_NAME.search(nm):
                return True
        defaults = [*fn.args.defaults, *[d for d in fn.args.kw_defaults if d is not None]]
        for dflt in defaults:
            if isinstance(dflt, ast.Call):
                fname = self.raw_dotted(dflt.func) or ""
                if fname.split(".")[-1] in ("Depends", "Security"):
                    return True
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and AUTH_NAME.search(n.id) and n.id not in ("auth",) and not n.id.startswith("_"):
                if re.search(r"(?i)(current_user|verify|authenticate|authorize|check_permission|require|get_jwt)", n.id):
                    return True
            if isinstance(n, ast.Attribute) and re.search(r"(?i)^(current_user|authenticated|is_authenticated|is_admin|user)$", n.attr) \
                    and (self.raw_dotted(n) or "").startswith(("request.", "g.", "flask_login.")):
                return True
        return False

    def _check_route(self, fn: ast.FunctionDef | ast.AsyncFunctionDef, routes: list[ast.Call]) -> None:
        path, methods = self._route_info(routes[0])
        label = f"{'/'.join(sorted(methods))} {path or fn.name}"
        sensitive = bool(SENSITIVE_ROUTE.search(path) or SENSITIVE_ROUTE.search(fn.name) or (methods & {"DELETE", "PUT", "PATCH"}))
        public = bool(PUBLIC_ROUTE.search(path) or PUBLIC_ROUTE.search(fn.name))
        authed = self._has_auth(fn, routes)
        facts = {"function": fn.name, "route": path, "methods": sorted(methods), "line": fn.lineno,
                 "sensitive": sensitive, "public": public, "authed": authed, "id_params": [], "idor_exposed": False}
        self.route_facts[fn.name] = facts
        if sensitive and not public and not authed:
            self.add("CG-BAC-001", fn, f"Sensitive route [{label}] '{fn.name}' has no authentication/authorization control",
                     snippet=self._snippet(fn), extra={"route": path, "methods": sorted(methods), "function": fn.name, "authed": authed})

        # IDOR: id-like path parameter used in lookup without any identity comparison
        path_params = set(re.findall(r"[<{](?:[a-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)[>}]", path))
        params = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}
        id_params = {p for p in (path_params or params) if ID_PARAM.search(p) and p in params}
        if id_params and not public:
            used_in_lookup = False
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    for a in [*n.args, *[k.value for k in n.keywords]]:
                        if any(isinstance(x, ast.Name) and x.id in id_params for x in ast.walk(a)):
                            used_in_lookup = True
                elif isinstance(n, ast.Subscript) and any(isinstance(x, ast.Name) and x.id in id_params for x in ast.walk(n.slice)):
                    used_in_lookup = True
            body_src = ast.get_source_segment(self.source, fn) or ""
            param_names = " ".join(params)
            has_identity = bool(IDENTITY_REF.search(body_src)) or bool(re.search(r"(?i)current_user|principal|token_data|identity", param_names))
            facts["id_params"] = sorted(id_params)
            facts["idor_exposed"] = bool(used_in_lookup and not has_identity)
            if used_in_lookup and not has_identity:
                self.add("CG-BAC-002", fn, f"Route [{label}] '{fn.name}' fetches objects by client-supplied "
                         f"{'/'.join(sorted(id_params))} with no ownership/permission check", snippet=self._snippet(fn),
                         extra={"route": path, "methods": sorted(methods), "function": fn.name, "id_params": sorted(id_params), "authed": authed})


# --------------------------------------------------------------------------- #
# Scanner facade + SARIF
# --------------------------------------------------------------------------- #
class SASTScanner:
    def __init__(self, use_semgrep: bool = False, semgrep_config: Optional[str] = None):
        # `use_semgrep` / `semgrep_config` are accepted only for backward compatibility and are ignored.
        self.notifications: list[dict] = []

    # -- core ------------------------------------------------------------------
    def scan_source(self, source: str, filename: str = "<string>") -> list[Finding]:
        try:
            tree = ast.parse(source, filename=filename)
        except SyntaxError as exc:
            self.notifications.append({"level": "error", "message": {"text": f"Could not parse {filename}: {exc.msg} (line {exc.lineno})"},
                                       "locations": [{"physicalLocation": {"artifactLocation": {"uri": filename}, "region": {"startLine": exc.lineno or 1}}}]})
            return []
        analyzer = PythonAnalyzer(source, filename)
        analyzer.visit(tree)
        findings = analyzer.findings
        findings.sort(key=lambda f: (f.line, f.col, f.rule_id))
        return findings

    def scan_file(self, path: str | Path, root: Optional[str | Path] = None) -> list[Finding]:
        p = Path(path)
        if p.stat().st_size > MAX_FILE_BYTES:
            self.notifications.append({"level": "warning", "message": {"text": f"Skipped {p} (larger than {MAX_FILE_BYTES} bytes)"}})
            return []
        rel = os.path.relpath(p, root).replace(os.sep, "/") if root else p.name
        return self.scan_source(p.read_text(encoding="utf-8", errors="replace"), rel)

    def scan(self, *, source: Optional[str] = None, filename: str = "<string>", path: Optional[str | Path] = None) -> list[Finding]:
        """Scan a source string or a path (file/dir) with the pure-ast engine."""
        self.notifications = []
        if source is not None:
            return self.scan_source(source, filename)
        if path is None:
            raise ValueError("Provide either source or path")
        p = Path(path)
        findings = self.scan_file(p, p.parent) if p.is_file() else self._scan_dir(p)
        return findings

    def _scan_dir(self, p: Path) -> list[Finding]:
        findings: list[Finding] = []
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                if fn.endswith(".py"):
                    findings += self.scan_file(Path(dirpath) / fn, p)
        return findings

    # -- SARIF -----------------------------------------------------------------
    def to_sarif(self, findings: list[Finding], artifacts: Optional[list[str]] = None) -> dict:
        used_rules: list[str] = []
        for f in findings:
            if f.rule_id not in used_rules:
                used_rules.append(f.rule_id)
        driver_rules = []
        for rid in used_rules:
            r = RULES.get(rid)
            if r:
                driver_rules.append({
                    "id": r.id, "name": r.name,
                    "shortDescription": {"text": r.title},
                    "fullDescription": {"text": r.description},
                    "help": {"text": r.help, "markdown": f"**{r.title}**\n\n{r.description}\n\n**Remediation:** {r.help}"},
                    "helpUri": f"https://cwe.mitre.org/data/definitions/{r.cwe.split('-')[1]}.html",
                    "defaultConfiguration": {"level": "error" if r.cvss >= 7 else "warning"},
                    "properties": {"tags": ["security", r.cwe, *( [r.owasp] if r.owasp else [])], "security-severity": f"{r.cvss:.1f}", "precision": "medium"},
                })
            else:
                driver_rules.append({"id": rid, "name": rid, "shortDescription": {"text": rid}, "properties": {"tags": ["security"]}})
        index = {rid: i for i, rid in enumerate(used_rules)}
        results = []
        for f in findings:
            fp = hashlib.sha256(f"{f.rule_id}:{f.file}:{f.snippet}".encode()).hexdigest()[:32]
            res = {
                "ruleId": f.rule_id, "ruleIndex": index[f.rule_id], "level": f.level,
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": f.line, "startColumn": f.col, "endLine": f.end_line, "endColumn": f.end_col,
                               "snippet": {"text": f.snippet}}}}],
                "partialFingerprints": {"primaryLocationLineHash/v1": fp},
                "properties": {"engine": f.engine, "taintedInput": f.tainted,
                               "security-severity": f"{(f.severity_score if f.severity_score is not None else RULES[f.rule_id].cvss if f.rule_id in RULES else 5.0):.1f}"},
            }
            if f.suppressed:
                res["suppressions"] = [{"kind": "inSource", "justification": "nosec / cyberguard: ignore comment"}]
            results.append(res)
        files = artifacts if artifacts is not None else sorted({f.file for f in findings})
        run = {
            "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION, "informationUri": "https://github.com/cyberguard-ai",
                                "semanticVersion": TOOL_VERSION, "rules": driver_rules}},
            "results": results,
            "artifacts": [{"location": {"uri": u, "uriBaseId": "%SRCROOT%"}} for u in files],
            "invocations": [{"executionSuccessful": not any(n["level"] == "error" for n in self.notifications),
                             "toolExecutionNotifications": self.notifications}],
            "properties": {"engine": "python-ast"},
        }
        return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}

    def summarize(self, findings: list[Finding]) -> dict:
        active = [f for f in findings if not f.suppressed]
        by_rule: dict[str, int] = {}
        by_level = {"error": 0, "warning": 0, "note": 0}
        for f in active:
            by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
            by_level[f.level] += 1
        return {"total": len(active), "suppressed": len(findings) - len(active), "by_level": by_level, "by_rule": by_rule}


def scan_code(source: str, filename: str = "<string>", use_semgrep: bool = False) -> dict:
    """Convenience: scan source and return {summary, findings, sarif}."""
    s = SASTScanner(use_semgrep=use_semgrep)
    findings = s.scan(source=source, filename=filename)
    return {"summary": s.summarize(findings), "findings": [f.to_dict() for f in findings], "sarif": s.to_sarif(findings, [filename])}
