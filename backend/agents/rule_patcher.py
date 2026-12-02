"""
Deterministic, offline remediation engine (no LLM, no network).

Uses the SAST findings (exact node positions) to rewrite vulnerable Python source with
AST-guided, minimal edits.  It is the last link of the healer's fallback chain, so the
system still produces verified patches when every LLM key is missing, invalid or rate-limited
(e.g. during a live presentation with no internet).

Supported fixes
    CG-SQLI-001   f-string / % / + / .format SQL  -> constant template + bound parameters
    CG-CMDI-001   os.system / shell=True          -> subprocess.run([argv...]) without a shell
    CG-CMDI-002   eval(x)                         -> ast.literal_eval(x)
    CG-DESER-001  pickle/marshal/dill -> json ; yaml.load -> yaml.safe_load ; numpy/torch flags
    CG-SECRET-001 hardcoded literal               -> os.environ.get("NAME")
    CG-PATH-001   tainted path data               -> _safe_filename() (+ SAFE_BASE_DIR containment)
    CG-BAC-001/2  Flask routes                    -> require_auth / require_admin + _authorize_object()
    CG-BAC-003    jwt.decode(verify off)          -> verified decode with algorithms allow-list
    CG-CFG-001/2  debug=True / verify=False       -> False / True
Anything it cannot fix with certainty is returned in ``unresolved`` (never silently ignored).
"""
from __future__ import annotations

import ast
import re
import string
from dataclasses import dataclass, field
from typing import Optional

from backend.scanners.sast_scanner import ID_PARAM, RULES, SASTScanner

HELPER_SAFE_PATH = '''
# --- CyberGuard: path-traversal protection helpers -----------------------------
SAFE_BASE_DIR = os.path.realpath(os.environ.get("SAFE_BASE_DIR", "./safe_files"))


def _safe_filename(name):
    """Reduce untrusted input to a single path component (no directories, no traversal)."""
    base = os.path.basename(str(name).replace("\\\\", "/"))
    if base in ("", ".", ".."):
        raise ValueError("invalid file name")
    return base
# -------------------------------------------------------------------------------
'''

HELPER_FILENAME_ONLY = '''
# --- CyberGuard: path-traversal protection helper ------------------------------
def _safe_filename(name):
    """Reduce untrusted input to a single path component (no directories, no traversal)."""
    base = os.path.basename(str(name).replace("\\\\", "/"))
    if base in ("", ".", ".."):
        raise ValueError("invalid file name")
    return base
# -------------------------------------------------------------------------------
'''

HELPER_AUTH = '''
# --- CyberGuard: authentication / authorization helpers (Flask) -----------------
import functools as _functools
import hmac as _hmac
import hashlib as _hashlib
from flask import abort as _abort, g as _g, request as _request


def _verify_token(token):
    """Validate 'user:role:signature' bearer tokens signed with HMAC-SHA256 (env APP_AUTH_SECRET)."""
    secret = os.environ.get("APP_AUTH_SECRET", "")
    parts = token.split(":")
    if not secret or len(parts) != 3:
        return None
    user, role, signature = parts
    expected = _hmac.new(secret.encode(), f"{user}:{role}".encode(), _hashlib.sha256).hexdigest()
    return {"user": user, "role": role} if _hmac.compare_digest(signature, expected) else None


def require_auth(view):
    """Reject the request with 401 unless a valid bearer token is presented."""
    @_functools.wraps(view)
    def wrapper(*args, **kwargs):
        header = _request.headers.get("Authorization", "")
        principal = _verify_token(header[7:]) if header.startswith("Bearer ") else None
        if principal is None:
            _abort(401)
        _g.principal = principal
        return view(*args, **kwargs)
    return wrapper


def require_admin(view):
    """Authenticated AND role == admin, else 401/403."""
    @_functools.wraps(view)
    @require_auth
    def wrapper(*args, **kwargs):
        if _g.principal["role"] != "admin":
            _abort(403)
        return view(*args, **kwargs)
    return wrapper


def _authorize_object(object_id):
    """Object-level authorization, deny by default: only admins may touch an arbitrary object.
    Extend with an ownership lookup (e.g. object.owner_id == principal) for per-user resources."""
    principal = getattr(_g, "principal", None)
    if principal is None or principal["role"] != "admin":
        _abort(403)
# -------------------------------------------------------------------------------
'''


@dataclass
class PatchResult:
    patched_code: str
    applied: list[dict] = field(default_factory=list)
    unresolved: list[dict] = field(default_factory=list)
    rounds: int = 0

    @property
    def changed(self) -> bool:
        return bool(self.applied)


class _Src:
    def __init__(self, text: str):
        self.b = text.encode("utf-8")
        self.starts = [0]
        for i, ch in enumerate(self.b):
            if ch == 10:
                self.starts.append(i + 1)

    def off(self, line: int, col: int) -> int:
        return self.starts[line - 1] + col

    def span(self, node: ast.AST) -> tuple[int, int]:
        return self.off(node.lineno, node.col_offset), self.off(node.end_lineno, node.end_col_offset)

    def text(self, node: ast.AST) -> str:
        s, e = self.span(node)
        return self.b[s:e].decode("utf-8")


def _u(node: ast.AST) -> str:
    return ast.unparse(node)


class RulePatcher:
    def __init__(self, scanner: Optional[SASTScanner] = None):
        self.scanner = scanner or SASTScanner(use_semgrep=False)

    # ------------------------------------------------------------------ driver
    def patch(self, code: str, filename: str = "snippet.py", max_rounds: int = 6) -> PatchResult:
        result = PatchResult(code)
        current = code
        for rnd in range(1, max_rounds + 1):
            findings = [f for f in self.scanner.scan_source(current, filename) if not f.suppressed]
            if not findings:
                break
            new, applied, unresolved = self._round(current, findings)
            if not applied:
                result.unresolved = unresolved
                break
            try:
                ast.parse(new)
            except SyntaxError:       # never emit broken code
                result.unresolved = unresolved + [{"rule_id": a["rule_id"], "line": a["line"], "reason": "generated code failed to parse"} for a in applied]
                break
            current = new
            result.applied += applied
            result.rounds = rnd
        else:
            unresolved = []
        remaining = [f for f in self.scanner.scan_source(current, filename) if not f.suppressed]
        result.patched_code = current
        known = {(u["rule_id"], u["line"]) for u in result.unresolved}
        for f in remaining:
            if (f.rule_id, f.line) not in known:
                result.unresolved.append({"rule_id": f.rule_id, "line": f.line, "reason": "no safe automatic rewrite available", "snippet": f.snippet})
        if not remaining:
            result.unresolved = []
        return result

    def _round(self, code: str, findings: list) -> tuple[str, list[dict], list[dict]]:
        tree = ast.parse(code)
        src = _Src(code)
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        self.aliases = self._aliases(tree)
        ctx = {"tree": tree, "src": src, "parents": parents, "edits": [], "imports": set(), "helpers": set(),
               "decorated": set(), "lines_done": set()}
        applied: list[dict] = []
        unresolved: list[dict] = []
        for f in findings:
            handler = {
                "CG-SQLI-001": self._fix_sqli, "CG-CMDI-001": self._fix_cmdi, "CG-CMDI-002": self._fix_eval,
                "CG-DESER-001": self._fix_deser, "CG-SECRET-001": self._fix_secret, "CG-PATH-001": self._fix_path,
                "CG-BAC-001": self._fix_auth, "CG-BAC-002": self._fix_auth, "CG-BAC-003": self._fix_jwt,
                "CG-CFG-001": self._fix_debug, "CG-CFG-002": self._fix_verify, "CG-BAC-004": self._fix_cors,
            }.get(f.rule_id)
            action = None
            if handler:
                try:
                    action = handler(f, ctx)
                except Exception:   # a handler bug must never break the pipeline
                    action = None
            if action:
                applied.append({"rule_id": f.rule_id, "line": f.line, "action": action})
            else:
                unresolved.append({"rule_id": f.rule_id, "line": f.line, "reason": "unsupported pattern for automatic rewrite", "snippet": f.snippet})
        if not applied:
            return code, [], unresolved
        new = self._apply(code, ctx)
        return new, applied, unresolved

    # ------------------------------------------------------------------ editing
    @staticmethod
    def _aliases(tree: ast.AST) -> dict[str, str]:
        out: dict[str, str] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    out[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    out[a.asname or a.name] = f"{n.module}.{a.name}"
        return out

    def _dotted(self, node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        return ""

    def _module_name(self, module: str) -> str:
        """Local name under which `module` is imported (falls back to the module itself)."""
        for local, full in self.aliases.items():
            if full == module:
                return local
        return module

    @staticmethod
    def _edit(ctx: dict, node: ast.AST, text: str) -> bool:
        s, e = ctx["src"].span(node)
        ctx["edits"].append((s, e, text))
        return True

    @staticmethod
    def _insert(ctx: dict, offset: int, text: str) -> None:
        ctx["edits"].append((offset, offset, text))

    def _apply(self, code: str, ctx: dict) -> str:
        b = ctx["src"].b
        edits = sorted(ctx["edits"], key=lambda t: (t[0], t[1]), reverse=True)
        last_start = len(b) + 1
        for s, e, text in edits:
            if e > last_start:        # overlapping edit -> picked up by the next round
                continue
            b = b[:s] + text.encode("utf-8") + b[e:]
            last_start = s
        out = b.decode("utf-8")
        return self._add_imports_and_helpers(out, ctx["imports"], ctx["helpers"])

    def _add_imports_and_helpers(self, code: str, imports: set[str], helpers: set[str]) -> str:
        if not imports and not helpers:
            return code
        tree = ast.parse(code)
        have = set()
        for n in tree.body:
            if isinstance(n, ast.Import):
                have |= {a.name for a in n.names if a.asname is None}
        if helpers:
            imports = set(imports) | {"os"}
        need = sorted(i for i in imports if i not in have)
        block = "".join(f"import {m}\n" for m in need)
        if "safe_path" in helpers or "safe_filename_only" in helpers:
            if "def _safe_filename" not in code:
                block += HELPER_FILENAME_ONLY
            if "safe_path" in helpers and "SAFE_BASE_DIR =" not in code:
                block += '\nSAFE_BASE_DIR = os.path.realpath(os.environ.get("SAFE_BASE_DIR", "./safe_files"))\n'
        if "auth" in helpers and "def require_auth" not in code:
            block += HELPER_AUTH
        lines = code.splitlines(keepends=True)
        last_import = 0
        for n in tree.body:
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                last_import = n.end_lineno
        if not last_import and tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(getattr(tree.body[0], "value", None), ast.Constant) \
                and isinstance(tree.body[0].value.value, str):
            last_import = tree.body[0].end_lineno
        if need and last_import and not helpers:
            pass
        lines.insert(last_import, block if block.endswith("\n") else block + "\n")
        return "".join(lines)

    # ------------------------------------------------------------------ lookup helpers
    def _calls_at(self, ctx: dict, f) -> list[ast.Call]:
        """Call nodes whose exact source span equals the finding's region (disambiguates chained calls)."""
        return [c for c in self._nodes_at(ctx["tree"], f.line, ast.Call)
                if c.col_offset == f.col - 1 and c.end_lineno == f.end_line and c.end_col_offset == f.end_col - 1]

    @staticmethod
    def _nodes_at(tree: ast.AST, line: int, types) -> list[ast.AST]:
        return [n for n in ast.walk(tree) if isinstance(n, types) and getattr(n, "lineno", None) == line]

    @staticmethod
    def _enclosing_func(ctx: dict, node: ast.AST):
        p = ctx["parents"].get(node)
        while p is not None and not isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef)):
            p = ctx["parents"].get(p)
        return p

    def _last_assign(self, ctx: dict, name: str, before_line: int, scope) -> Optional[ast.Assign]:
        body_owner = scope if scope is not None else ctx["tree"]
        best = None
        for n in ast.walk(body_owner):
            if isinstance(n, ast.Assign) and n.lineno < before_line and len(n.targets) == 1 \
                    and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name:
                best = n
            if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == name and n.lineno < before_line:
                return None   # incrementally built string: leave to a human / LLM
        return best

    # ------------------------------------------------------------------ string tokenisation
    def _tokens(self, expr: ast.AST) -> Optional[list[tuple[str, object]]]:
        """Decompose a dynamically built string into [('text', str) | ('param', ast.expr)]."""
        if isinstance(expr, ast.Constant):
            return [("text", expr.value)] if isinstance(expr.value, str) else None
        if isinstance(expr, ast.JoinedStr):
            out: list = []
            for v in expr.values:
                if isinstance(v, ast.Constant):
                    out.append(("text", v.value))
                elif isinstance(v, ast.FormattedValue):
                    if v.format_spec is not None or v.conversion not in (-1, None):
                        return None
                    out.append(("param", v.value))
                else:
                    return None
            return out
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            l, r = self._tokens(expr.left), self._tokens(expr.right)
            if l is None or r is None:
                # non-string operand: treat as parameter
                l = l if l is not None else [("param", expr.left)]
                r = r if r is not None else [("param", expr.right)]
            return l + r
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod) and isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str):
            pieces = re.split(r"%[sd]", expr.left.value)
            args = list(expr.right.elts) if isinstance(expr.right, ast.Tuple) else [expr.right]
            if len(pieces) - 1 != len(args) or re.search(r"%[^sd%]", expr.left.value.replace("%%", "")):
                return None
            out = []
            for i, piece in enumerate(pieces):
                out.append(("text", piece))
                if i < len(args):
                    out.append(("param", args[i]))
            return out
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format" \
                and isinstance(expr.func.value, ast.Constant) and isinstance(expr.func.value.value, str):
            out, auto = [], 0
            kw = {k.arg: k.value for k in expr.keywords if k.arg}
            for lit, field_name, spec, conv in string.Formatter().parse(expr.func.value.value):
                if lit:
                    out.append(("text", lit))
                if field_name is None:
                    continue
                if spec or conv:
                    return None
                if field_name == "":
                    if auto >= len(expr.args):
                        return None
                    out.append(("param", expr.args[auto]))
                    auto += 1
                elif field_name.isdigit() and int(field_name) < len(expr.args):
                    out.append(("param", expr.args[int(field_name)]))
                elif field_name in kw:
                    out.append(("param", kw[field_name]))
                else:
                    return None
            return out
        return [("param", expr)]

    @staticmethod
    def _merge(tokens: list) -> list:
        out: list = []
        for kind, val in tokens:
            if kind == "text" and out and out[-1][0] == "text":
                out[-1] = ("text", out[-1][1] + val)
            elif not (kind == "text" and val == ""):
                out.append((kind, val))
        return out

    def _sql_template(self, tokens: list, placeholder: str) -> tuple[str, list[ast.expr]]:
        toks = self._merge(tokens)
        cur, params, strip = "", [], 0
        for i, (kind, val) in enumerate(toks):
            if kind == "text":
                cur += val[strip:]
                strip = 0
                continue
            nxt = toks[i + 1][1] if i + 1 < len(toks) and toks[i + 1][0] == "text" else ""
            mp = re.search(r"""(['"])([^'"]*)$""", cur)
            mn = re.match(r"""([^'"]*)(['"])""", nxt)
            expr = val
            if mp and mn and mp.group(1) == mn.group(2):
                prefix, suffix = mp.group(2), mn.group(1)
                cur = cur[:mp.start()] + "\x00"
                strip = mn.end()
                if prefix or suffix:
                    parts: list = []
                    if prefix:
                        parts.append(ast.Constant(prefix))
                    parts.append(ast.FormattedValue(value=expr, conversion=-1))
                    if suffix:
                        parts.append(ast.Constant(suffix))
                    expr = ast.JoinedStr(values=parts)
            else:
                cur += "\x00"
            params.append(expr)
        text = cur.replace("%", "%%") if placeholder == "%s" else cur
        return text.replace("\x00", placeholder), params

    # ------------------------------------------------------------------ SQL injection
    def _fix_sqli(self, f, ctx) -> Optional[str]:
        calls = self._calls_at(ctx, f)
        if not calls:
            return None
        call = calls[0]
        if len(call.args) != 1 or call.keywords:
            return None
        placeholder = "?" if any(v.startswith("sqlite3") for v in self.aliases.values()) else "%s"
        q = call.args[0]
        func = self._enclosing_func(ctx, call)
        if isinstance(q, ast.Name):
            assign = self._last_assign(ctx, q.id, call.lineno, func)
            if assign is None:
                return None
            tokens = self._tokens(assign.value)
            if tokens is None:
                return None
            template, params = self._sql_template(tokens, placeholder)
            if not params:
                return None
            self._edit(ctx, assign.value, _u(ast.Constant(template)))
            pname = f"{q.id}_params"
            indent = " " * assign.col_offset
            end_off = ctx["src"].off(assign.end_lineno, assign.end_col_offset)
            self._insert(ctx, end_off, f"\n{indent}{pname} = ({', '.join(_u(p) for p in params)},)")
            self._edit(ctx, q, f"{q.id}, {pname}")
            return f"SQL text moved to a constant template; {len(params)} value(s) bound via {pname}"
        tokens = self._tokens(q)
        if tokens is None:
            return None
        template, params = self._sql_template(tokens, placeholder)
        if not params:
            return None
        self._edit(ctx, q, f"{_u(ast.Constant(template))}, ({', '.join(_u(p) for p in params)},)")
        return f"parameterized query ({len(params)} bound value(s), placeholder '{placeholder}')"

    # ------------------------------------------------------------------ command injection
    def _argv(self, expr: ast.AST) -> Optional[ast.List]:
        toks = self._tokens(expr)
        if not toks:
            return None
        words: list[list] = []
        cur: list = []
        for kind, val in self._merge(toks):
            if kind == "text":
                if re.search(r"""['"|&;<>$`()\\*?{}]""", val):
                    return None
                for piece in re.split(r"(\s+)", val):
                    if not piece:
                        continue
                    if piece.isspace():
                        if cur:
                            words.append(cur)
                            cur = []
                    else:
                        cur.append(("text", piece))
            else:
                cur.append(("param", val))
        if cur:
            words.append(cur)
        if not words or any(k == "param" for k, _ in words[0]):
            return None
        elts: list[ast.expr] = []
        for w in words:
            if len(w) == 1 and w[0][0] == "text":
                elts.append(ast.Constant(w[0][1]))
            elif len(w) == 1:
                elts.append(w[0][1])
            else:
                vals = [ast.Constant(v) if k == "text" else ast.FormattedValue(value=v, conversion=-1) for k, v in w]
                elts.append(ast.JoinedStr(values=vals))
        return ast.List(elts=elts, ctx=ast.Load())

    def _fix_cmdi(self, f, ctx) -> Optional[str]:
        calls = self._calls_at(ctx, f)
        if not calls:
            return None
        call = calls[0]
        name = self._dotted(call.func)
        if not call.args:
            return None
        func = self._enclosing_func(ctx, call)
        arg = call.args[0]
        arg_text = None
        if isinstance(arg, ast.Name):
            assign = self._last_assign(ctx, arg.id, call.lineno, func)
            if assign is None:
                return None
            argv = self._argv(assign.value)
            if argv is None:
                return None
            self._edit(ctx, assign.value, _u(argv))
            arg_text = arg.id
        else:
            argv = self._argv(arg)
            if argv is None:
                return None
            arg_text = _u(argv)
        sp = self._module_name("subprocess")
        ctx["imports"].add("subprocess")
        if name == "os.system":
            self._edit(ctx, call, f"{sp}.run({arg_text}, check=False).returncode")
            return "os.system(<string>) replaced by subprocess.run(<argv list>) without a shell"
        if name.startswith("subprocess."):
            kws = [k for k in call.keywords if k.arg != "shell"]
            rest = [_u(a) for a in call.args[1:]] + [f"{k.arg}={_u(k.value)}" if k.arg else f"**{_u(k.value)}" for k in kws]
            self._edit(ctx, call, f"{_u(call.func)}({', '.join([arg_text, *rest])})")
            return "shell=True removed; command passed as an argv list"
        return None

    # ------------------------------------------------------------------ eval / deserialization
    def _fix_eval(self, f, ctx) -> Optional[str]:
        calls = self._calls_at(ctx, f)
        if not calls or self._dotted(calls[0].func) not in ("eval", "builtins.eval") or len(calls[0].args) != 1:
            return None
        ctx["imports"].add("ast")
        self._edit(ctx, calls[0], f"ast.literal_eval({_u(calls[0].args[0])})")
        return "eval() replaced by ast.literal_eval() (literals only)"

    def _fix_deser(self, f, ctx) -> Optional[str]:
        calls = self._calls_at(ctx, f)
        if not calls:
            return None
        call = calls[0]
        name = self._dotted(call.func)
        last = name.rsplit(".", 1)[-1]
        mod = name.rsplit(".", 1)[0] if "." in name else ""
        if mod in ("pickle", "cPickle", "_pickle", "marshal", "dill") and last in ("load", "loads"):
            ctx["imports"].add("json")
            self._edit(ctx, call.func, f"json.{last}")
            return f"{name}() replaced by json.{last}() (data-only format)"
        if mod == "jsonpickle" and last == "decode":
            ctx["imports"].add("json")
            self._edit(ctx, call.func, "json.loads")
            return "jsonpickle.decode() replaced by json.loads()"
        if mod == "pandas" and last == "read_pickle":
            return None
        if mod == "yaml" and last in ("load", "load_all", "full_load", "full_load_all", "unsafe_load", "unsafe_load_all"):
            safe = "safe_load_all" if last.endswith("_all") else "safe_load"
            args = [_u(a) for a in call.args[:1]] + [f"{k.arg}={_u(k.value)}" for k in call.keywords if k.arg not in ("Loader",)]
            prefix = _u(call.func.value) if isinstance(call.func, ast.Attribute) else self._module_name("yaml")
            self._edit(ctx, call, f"{prefix}.{safe}({', '.join(args)})")
            return f"yaml.{last}() replaced by yaml.{safe}()"
        if name == "numpy.load":
            for k in call.keywords:
                if k.arg == "allow_pickle":
                    self._edit(ctx, k.value, "False")
                    return "numpy.load(allow_pickle=False)"
        if name == "torch.load":
            rest = [_u(a) for a in call.args] + [f"{k.arg}={_u(k.value)}" for k in call.keywords if k.arg != "weights_only"]
            self._edit(ctx, call, f"{_u(call.func)}({', '.join(rest + ['weights_only=True'])})")
            return "torch.load(weights_only=True)"
        return None

    # ------------------------------------------------------------------ secrets
    def _secret_name(self, ctx: dict, const: ast.Constant) -> str:
        p = ctx["parents"].get(const)
        if isinstance(p, ast.keyword) and p.arg:
            return p.arg
        if isinstance(p, ast.Dict):
            for k, v in zip(p.keys, p.values):
                if v is const and isinstance(k, ast.Constant):
                    return str(k.value)
        if isinstance(p, (ast.Assign, ast.AnnAssign)):
            t = p.targets[0] if isinstance(p, ast.Assign) else p.target
            if isinstance(t, ast.Name):
                return t.id
            if isinstance(t, ast.Attribute):
                return t.attr
            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                return str(t.slice.value)
        if isinstance(p, ast.Compare):
            for o in [p.left, *p.comparators]:
                if isinstance(o, ast.Name):
                    return o.id
                if isinstance(o, ast.Attribute):
                    return o.attr
        return f"SECRET_LINE_{const.lineno}"

    def _fix_secret(self, f, ctx) -> Optional[str]:
        done = False
        for c in self._nodes_at(ctx["tree"], f.line, ast.Constant):
            if not isinstance(c.value, str) or len(c.value) < 4:
                continue
            if c.value.isupper() and "_" in c.value:
                continue
            if self._looks_secret(c, f):
                env = re.sub(r"[^A-Za-z0-9]+", "_", self._secret_name(ctx, c)).strip("_").upper()
                ctx["imports"].add("os")
                self._edit(ctx, c, f'os.environ.get("{env}")')
                done = True
        return "hardcoded secret replaced by an environment variable lookup (rotate the exposed value)" if done else None

    def _looks_secret(self, c: ast.Constant, f) -> bool:
        from backend.scanners.sast_scanner import SECRET_PATTERNS, PLACEHOLDER
        if any(rx.search(c.value) for _, rx in SECRET_PATTERNS):
            return True
        return not PLACEHOLDER.match(c.value)

    # ------------------------------------------------------------------ path traversal
    def _fix_path(self, f, ctx) -> Optional[str]:
        leaves = f.extra.get("leaves") or []
        if not leaves:
            return None
        n_done = 0
        for (l, c, el, ec) in leaves:
            cand = [n for n in ast.walk(ctx["tree"]) if isinstance(n, ast.expr) and getattr(n, "lineno", None) == l
                    and n.col_offset == c and n.end_lineno == el and n.end_col_offset == ec]
            if not cand:
                continue
            leaf = cand[0]
            parent = ctx["parents"].get(leaf)
            if isinstance(parent, ast.Call) and self._dotted(parent.func) == "os.path.join":
                self._edit(ctx, leaf, f"_safe_filename({_u(leaf)})")
                ctx["helpers"].add("safe_filename_only")
            elif isinstance(parent, ast.Call):
                self._edit(ctx, leaf, f"os.path.join(SAFE_BASE_DIR, _safe_filename({_u(leaf)}))")
                ctx["helpers"].add("safe_path")
            else:
                self._edit(ctx, leaf, f"_safe_filename({_u(leaf)})")
                ctx["helpers"].add("safe_filename_only")
            n_done += 1
        return f"{n_done} user-controlled path component(s) reduced to a safe file name / confined to SAFE_BASE_DIR" if n_done else None

    # ------------------------------------------------------------------ access control (Flask)
    def _fix_auth(self, f, ctx) -> Optional[str]:
        if not any(v == "flask" or v.startswith("flask.") for v in self.aliases.values()):
            return None
        funcs = [n for n in self._nodes_at(ctx["tree"], f.line, (ast.FunctionDef, ast.AsyncFunctionDef))]
        if not funcs:
            return None
        fn = funcs[0]
        route = f.extra.get("route", "") or fn.name
        is_admin = bool(re.search(r"(?i)admin", route + fn.name))
        actions = []
        has_deco = any(re.search(r"(?i)(require_auth|require_admin|login_required|jwt_required)",
                                 self._dotted(d.func if isinstance(d, ast.Call) else d)) for d in fn.decorator_list)
        if not has_deco and fn not in ctx["decorated"]:
            deco = "require_admin" if is_admin else "require_auth"
            line_start = ctx["src"].starts[fn.lineno - 1]
            self._insert(ctx, line_start, f"{' ' * fn.col_offset}@{deco}\n")
            ctx["decorated"].add(fn)
            ctx["helpers"].add("auth")
            actions.append(f"@{deco} added")
        if f.rule_id == "CG-BAC-002" and f.extra.get("id_params"):
            first = fn.body[0]
            if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) and isinstance(first.value.value, str) and len(fn.body) > 1:
                first = fn.body[1]
            if first.lineno == fn.lineno:
                return None
            idp = f.extra["id_params"][0]
            self._insert(ctx, ctx["src"].starts[first.lineno - 1], f"{' ' * first.col_offset}_authorize_object({idp})\n")
            ctx["helpers"].add("auth")
            actions.append(f"_authorize_object({idp}) check (deny by default)")
        return ", ".join(actions) if actions else None

    # ------------------------------------------------------------------ misc
    def _fix_jwt(self, f, ctx) -> Optional[str]:
        calls = self._calls_at(ctx, f)
        if not calls or not calls[0].args:
            return None
        call = calls[0]
        ctx["imports"].add("os")
        extra = [f"{k.arg}={_u(k.value)}" for k in call.keywords if k.arg not in ("options", "verify", "algorithms", "key")]
        parts = [_u(call.args[0]), 'os.environ.get("JWT_SECRET", "")', 'algorithms=["HS256"]', *extra]
        self._edit(ctx, call, f"{_u(call.func)}({', '.join(parts)})")
        return "JWT signature verification enforced (HS256 allow-list, key from JWT_SECRET)"

    def _fix_debug(self, f, ctx) -> Optional[str]:
        for call in self._nodes_at(ctx["tree"], f.line, ast.Call):
            for k in call.keywords:
                if k.arg == "debug" and isinstance(k.value, ast.Constant) and k.value.value is True:
                    self._edit(ctx, k.value, "False")
                    return "debug=False"
        return None

    def _fix_verify(self, f, ctx) -> Optional[str]:
        for call in self._nodes_at(ctx["tree"], f.line, ast.Call):
            for k in call.keywords:
                if k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False:
                    self._edit(ctx, k.value, "True")
                    return "TLS certificate verification re-enabled"
        return None

    def _fix_cors(self, f, ctx) -> Optional[str]:
        for const in self._nodes_at(ctx["tree"], f.line, ast.Constant):
            if const.value == "*":
                self._edit(ctx, const, '"http://localhost:8501"')
                return "wildcard CORS origin replaced by an explicit origin"
        return None
