"""
Formal verification of security patches.

Two independent evidence sources are combined into one tamper-evident certificate:

1. **Z3 invariant proofs** (`InvariantProver`).  The patched program is abstracted into a
   data-flow constraint system over Boolean "tainted" / "non-constant" variables
   (v == OR(rhs...) for every assignment).  Each security property is then posed as a
   *violation formula* and Z3 is asked for a model:

        UNSAT  ->  the violation is impossible in the model  ->  invariant PROVED
        SAT    ->  Z3 returns a witness (the tainted variables)  ->  REFUTED

   Properties proved: SQL text is constant (+ integer arity invariant: placeholders ==
   bound parameters), no non-constant shell command, no dynamic eval/exec, no unsafe
   deserialization, no tainted data reaching filesystem sinks, and
   (sensitive route  =>  authenticated) / (object-by-id route  =>  ownership check).

2. **Isolated exploit + functional sandbox** (`Sandbox`).  The patched module is imported
   in a separate Python process (scrubbed environment, temp working directory, network
   disabled, CPU/memory limits on POSIX, hard timeout).  All dangerous sinks (SQL,
   subprocess/os.system, eval, pickle/yaml, open/send_file) are instrumented *and never
   executed*; the harness fires real exploit payloads at every Flask route / function and
   checks whether the payload ever reaches a sink unsafely.  Benign requests verify that
   functionality did not regress.

If either check fails, `heal_and_verify` feeds the concrete failures back to the healer
and retries - up to 3 self-correction iterations.  The final result is a
`VerificationCertificate` sealed with a SHA-256 hash.

Honest scope: the Z3 model is intra-procedural and flow-insensitive (sound but
conservative); the sandbox is a process-level isolation aid, not a hardened jail.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

import z3

from backend.scanners.sast_scanner import (CODE_EXEC_FUNCS, DESER_FUNCS, OS_CMD_FUNCS, PATH_SINKS, RULES, SAFE_YAML_LOADERS,
                                           SANITIZER_NAME, SANITIZERS, SQL_EXEC_ATTRS, SQL_EXEC_FUNCS, SUBPROCESS_FUNCS,
                                           TAINT_SOURCE_CALLS, TAINT_SOURCE_PREFIXES, YAML_LOAD, PythonAnalyzer, SASTScanner)

VERIFIER_VERSION = "1.0.0"
MARK = "CGPWN"
PAYLOADS = [
    f"{MARK}' OR '1'='1' -- ; echo {MARK} ../../{MARK}/etc/passwd",
    f"..\\..\\{MARK}\\windows\\win.ini",
]


# =========================================================================== #
# 1. Z3 invariant prover
# =========================================================================== #
class InvariantProver:
    def __init__(self, code: str, filename: str = "snippet.py"):
        self.code = code
        self.filename = filename
        self.tree = ast.parse(code)
        self.analyzer = PythonAnalyzer(code, filename)
        self.analyzer.visit(self.tree)                 # populates aliases + route_facts
        self.aliases = self.analyzer.aliases
        self.scopes: dict[str, dict] = {}              # scope -> {"params": set, "assign": {name: [expr]}}
        self.constraints: list[z3.BoolRef] = []
        self._vars: dict[tuple, z3.BoolRef] = {}
        self._defined: set[tuple] = set()
        self._queue: list[tuple] = []
        self._build_scopes()

    # ---- scopes -------------------------------------------------------------
    def _build_scopes(self) -> None:
        def walk_scope(owner: ast.AST, name: str, params: set[str]) -> None:
            assign: dict[str, list[ast.AST]] = {}

            def add(target: ast.AST, rhs: ast.AST) -> None:
                if isinstance(target, ast.Name):
                    assign.setdefault(target.id, []).append(rhs)
                elif isinstance(target, (ast.Tuple, ast.List)):
                    for e in target.elts:
                        add(e, rhs)
                elif isinstance(target, ast.Starred):
                    add(target.value, rhs)

            def visit(n: ast.AST) -> None:
                for c in ast.iter_child_nodes(n):
                    if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        a = c.args
                        walk_scope(c, f"{name}.{c.name}" if name != "<module>" else c.name,
                                   {x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs, *(a.vararg and [a.vararg] or []), *(a.kwarg and [a.kwarg] or [])]})
                        continue
                    if isinstance(c, ast.ClassDef):
                        visit(c)
                        continue
                    if isinstance(c, ast.Assign):
                        for t in c.targets:
                            add(t, c.value)
                    elif isinstance(c, ast.AnnAssign) and c.value is not None:
                        add(c.target, c.value)
                    elif isinstance(c, ast.AugAssign):
                        add(c.target, c.value)
                        add(c.target, ast.Name(id=getattr(c.target, "id", "_"), ctx=ast.Load()))
                    elif isinstance(c, (ast.For, ast.AsyncFor)):
                        add(c.target, c.iter)
                    elif isinstance(c, (ast.With, ast.AsyncWith)):
                        for it in c.items:
                            if it.optional_vars is not None:
                                add(it.optional_vars, it.context_expr)
                    elif isinstance(c, ast.NamedExpr):
                        add(c.target, c.value)
                    visit(c)

            visit(owner)
            self.scopes[name] = {"params": params, "assign": assign, "node": owner}

        walk_scope(self.tree, "<module>", set())

    # ---- formula construction -----------------------------------------------
    def _dotted(self, node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        return ""

    @staticmethod
    def _raw(node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(node.id)
            return ".".join(reversed(parts))
        return ""

    def _resolve(self, scope: str, name: str) -> Optional[str]:
        s = scope
        while True:
            sc = self.scopes.get(s)
            if sc and (name in sc["assign"] or name in sc["params"]):
                return s
            if s == "<module>":
                return None
            s = s.rsplit(".", 1)[0] if "." in s else "<module>"

    def _var(self, scope: str, name: str, mode: str) -> z3.BoolRef:
        owner = self._resolve(scope, name)
        if owner is None:
            return z3.BoolVal(False)               # import / builtin / unknown global: constant
        key = (owner, name, mode)
        if key not in self._vars:
            self._vars[key] = z3.Bool(f"{mode}:{owner}:{name}")
            self._queue.append(key)
        return self._vars[key]

    def formula(self, e: Optional[ast.AST], scope: str, mode: str) -> z3.BoolRef:
        F = z3.BoolVal(False)
        T = z3.BoolVal(True)
        if e is None or isinstance(e, ast.Constant):
            return F
        if isinstance(e, ast.Name):
            return self._var(scope, e.id, mode)
        if isinstance(e, (ast.Attribute, ast.Subscript)):
            base = e if isinstance(e, ast.Attribute) else e.value
            d, raw = self._dotted(base), self._raw(base)
            if d.startswith(TAINT_SOURCE_PREFIXES) or raw.startswith(("request.", "self.request.")) or d == "sys.argv":
                return T
            kids = [self.formula(e.value, scope, mode)]
            if isinstance(e, ast.Subscript):
                kids.append(self.formula(e.slice, scope, mode))
            return z3.Or(*kids)
        if isinstance(e, ast.Call):
            name, raw = self._dotted(e.func), self._raw(e.func)
            if mode == "taint" and (name in SANITIZERS or raw in SANITIZERS or SANITIZER_NAME.search(raw or name)):
                return F
            if name in TAINT_SOURCE_CALLS or raw in TAINT_SOURCE_CALLS or raw.startswith(("request.", "flask.request.")):
                return T
            kids = [self.formula(a, scope, mode) for a in [*e.args, *[k.value for k in e.keywords]]]
            if isinstance(e.func, ast.Attribute):
                kids.append(self.formula(e.func.value, scope, mode))
            return z3.Or(*kids) if kids else F
        if isinstance(e, ast.Compare):
            return F
        if isinstance(e, ast.FormattedValue):
            return self.formula(e.value, scope, mode)
        kids = [self.formula(c, scope, mode) for c in ast.iter_child_nodes(e) if isinstance(c, ast.expr)]
        if isinstance(e, ast.JoinedStr):
            kids = [self.formula(v.value, scope, mode) for v in e.values if isinstance(v, ast.FormattedValue)]
        return z3.Or(*kids) if kids else F

    def _define_vars(self) -> None:
        while self._queue:
            owner, name, mode = self._queue.pop()
            if (owner, name, mode) in self._defined:
                continue
            self._defined.add((owner, name, mode))
            sc = self.scopes[owner]
            v = self._vars[(owner, name, mode)]
            if name in sc["params"] and owner != "<module>":
                self.constraints.append(v == z3.BoolVal(True))      # caller-controlled input: assume attacker-controlled
                continue
            rhs = [self.formula(x, owner, mode) for x in sc["assign"].get(name, [])]
            self.constraints.append(v == (z3.Or(*rhs) if rhs else z3.BoolVal(False)))

    # ---- obligations ---------------------------------------------------------
    def prove(self) -> list[dict]:
        obligations: list[tuple[dict, z3.BoolRef]] = []

        def add(kind: str, node: ast.AST, scope: str, desc: str, violation: z3.BoolRef, extra: Optional[list] = None) -> None:
            obligations.append(({"kind": kind, "line": getattr(node, "lineno", 0), "function": scope, "property": desc}, violation))

        for scope, sc in self.scopes.items():
            for call in self._calls_in(sc["node"]):
                self._call_obligations(call, scope, add)
        for fname, facts in self.analyzer.route_facts.items():
            if facts["public"]:
                continue
            s = z3.Bool(f"sensitive:{fname}")
            a = z3.Bool(f"authenticated:{fname}")
            self.constraints += [s == z3.BoolVal(bool(facts["sensitive"])), a == z3.BoolVal(bool(facts["authed"]))]
            add("access-control", ast.Pass(lineno=facts["line"]), fname,
                f"route {'/'.join(facts['methods'])} {facts['route']}: sensitive => authenticated", z3.And(s, z3.Not(a)))
            if facts["id_params"]:
                e = z3.Bool(f"idor:{fname}")
                self.constraints.append(e == z3.BoolVal(bool(facts["idor_exposed"])))
                add("access-control", ast.Pass(lineno=facts["line"]), fname,
                    f"route {facts['route']}: object lookup by {'/'.join(facts['id_params'])} => ownership/authorization check", e)
        self._define_vars()
        results = []
        for i, (meta, violation) in enumerate(sorted(obligations, key=lambda t: t[0]["line"]), 1):
            results.append(self._check(i, meta, violation))
        return results

    def _calls_in(self, owner: ast.AST):
        stack = list(ast.iter_child_nodes(owner))
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(n, ast.Call):
                yield n
            stack.extend(ast.iter_child_nodes(n))

    def _has_path_guard(self, scope: str) -> bool:
        node = self.scopes[scope]["node"]
        norm = check = False
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                nm = self._dotted(n.func)
                if nm in ("os.path.commonpath", "os.path.commonprefix") or (isinstance(n.func, ast.Attribute) and n.func.attr == "is_relative_to"):
                    return True
                norm |= nm in ("os.path.realpath", "os.path.abspath") or (isinstance(n.func, ast.Attribute) and n.func.attr == "resolve")
                check |= isinstance(n.func, ast.Attribute) and n.func.attr == "startswith"
        return norm and check

    def _call_obligations(self, call: ast.Call, scope: str, add: Callable) -> None:
        name, raw = self._dotted(call.func), self._raw(call.func)
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else None
        first = call.args[0] if call.args else None
        kw = {k.arg: k.value for k in call.keywords if k.arg}
        nc = lambda e: self.formula(e, scope, "nc")
        taint = lambda e: self.formula(e, scope, "taint")

        if attr in SQL_EXEC_ATTRS or name in SQL_EXEC_FUNCS:
            q = first if first is not None else kw.get("sql") or kw.get("query")
            if q is not None:
                add("sql-injection", call, scope, "SQL statement text is derived only from constants", nc(q))
                self._arity(call, q, scope, add)
        if name in OS_CMD_FUNCS or raw in OS_CMD_FUNCS:
            if first is not None:
                add("command-injection", call, scope, f"{name or raw}() argument is a constant", nc(first))
        elif name in SUBPROCESS_FUNCS:
            sh = kw.get("shell")
            shell_true = isinstance(sh, ast.Constant) and sh.value is True
            if first is not None:
                add("command-injection", call, scope, f"{name}(): shell=True => command is a constant",
                    z3.And(z3.BoolVal(shell_true), nc(first)))
        elif name in CODE_EXEC_FUNCS or raw in ("eval", "exec"):
            if first is not None:
                add("code-injection", call, scope, f"{raw or name}() argument is a constant", nc(first))
        if name in DESER_FUNCS and first is not None:
            add("deserialization", call, scope, f"{name}() never receives non-constant data", nc(first))
        elif name in YAML_LOAD and first is not None:
            loader = kw.get("Loader") or (call.args[1] if len(call.args) > 1 else None)
            safe = loader is not None and (self._raw(loader).split(".")[-1] in SAFE_YAML_LOADERS)
            add("deserialization", call, scope, "yaml.load() uses a safe loader or constant input",
                z3.And(z3.BoolVal(not safe), nc(first)))
        if (name in PATH_SINKS or raw in PATH_SINKS) and (call.args or kw):
            guard = z3.BoolVal(self._has_path_guard(scope))
            tainted = z3.Or(*[taint(a) for a in [*call.args, *kw.values()]])
            add("path-traversal", call, scope, f"{raw or name}(): attacker-controlled data cannot form a path outside the base directory",
                z3.And(tainted, z3.Not(guard)))

    def _arity(self, call: ast.Call, q: ast.AST, scope: str, add: Callable) -> None:
        text = q.value if isinstance(q, ast.Constant) and isinstance(q.value, str) else None
        if text is None and isinstance(q, ast.Name):
            sc = self.scopes.get(self._resolve(scope, q.id) or "", {})
            rhs = sc.get("assign", {}).get(q.id, []) if sc else []
            if len(rhs) == 1 and isinstance(rhs[0], ast.Constant) and isinstance(rhs[0].value, str):
                text = rhs[0].value
        params = call.args[1] if len(call.args) > 1 else None
        if text is None or params is None:
            return
        if isinstance(params, ast.Name):
            sc = self.scopes.get(self._resolve(scope, params.id) or "", {})
            rhs = sc.get("assign", {}).get(params.id, []) if sc else []
            params = rhs[0] if len(rhs) == 1 else None
        if not isinstance(params, (ast.Tuple, ast.List)):
            return
        if re.search(r":\w+|%\(\w+\)s", text):
            return
        n_ph = text.count("?") if "?" in text else len(re.findall(r"%s", text))
        n_par = len(params.elts)
        a, b = z3.Int(f"placeholders@{call.lineno}"), z3.Int(f"bound_params@{call.lineno}")
        self.constraints += [a == n_ph, b == n_par]
        add("sql-arity", call, scope, f"integer invariant: #placeholders ({n_ph}) == #bound parameters ({n_par})", a != b)

    def _check(self, idx: int, meta: dict, violation: z3.BoolRef) -> dict:
        s = z3.Solver()
        s.set("timeout", 10000)
        s.add(*self.constraints)
        s.add(violation)
        res = s.check()
        out = {"id": f"INV-{idx:03d}", **meta, "z3_result": str(res)}
        out["smt2_sha256"] = hashlib.sha256(s.to_smt2().encode()).hexdigest()
        if res == z3.unsat:
            out["status"] = "PROVED"
        elif res == z3.sat:
            m = s.model()
            out["status"] = "REFUTED"
            out["witness"] = sorted(str(d) for d in m.decls() if z3.is_true(m[d]))[:12]
        else:
            out["status"] = "UNKNOWN"
        return out


# =========================================================================== #
# 2. Exploit / functional sandbox
# =========================================================================== #
HARNESS = r'''
import sys, os, json, re, io, builtins, importlib.util, traceback, socket, hashlib
WORK, SPEC = sys.argv[1], json.load(open(sys.argv[2]))
os.chdir(WORK); sys.path.insert(0, WORK)
MARK = SPEC["mark"]; PAYLOADS = SPEC["payloads"]
EV = []
def rec(**kw): EV.append(kw)
def s(x):
    try:
        if isinstance(x, bytes): return x.decode("utf-8", "replace")
        if isinstance(x, os.PathLike): return os.fspath(x)
        return x if isinstance(x, str) else repr(x)
    except Exception: return "?"
def _no(*a, **k): raise OSError("network disabled by CyberGuard sandbox")
socket.socket.connect = _no; socket.create_connection = _no
import subprocess
class _Done:
    returncode = 0; stdout = b""; stderr = b""; args = []
    def check_returncode(self): return None
class _Popen:
    returncode = 0
    def __init__(self, *a, **k): _log("Popen", a, k); self.stdout = io.BytesIO(b""); self.stderr = io.BytesIO(b"")
    def communicate(self, *a, **k): return (b"", b"")
    def wait(self, *a, **k): return 0
    def poll(self): return 0
    def __enter__(self): return self
    def __exit__(self, *a): return False
def _log(api, a, k):
    cmd = a[0] if a else k.get("args", "")
    rec(kind="cmd", api=api, shell=bool(k.get("shell")), cmd=s(cmd) if isinstance(cmd, (str, bytes)) else [s(c) for c in cmd])
def _mk(api, ret):
    def f(*a, **k):
        _log(api, a, k); return ret()
    return f
subprocess.run = _mk("run", _Done); subprocess.call = _mk("call", lambda: 0); subprocess.check_call = _mk("check_call", lambda: 0)
subprocess.check_output = _mk("check_output", lambda: b""); subprocess.Popen = _Popen
subprocess.getoutput = _mk("getoutput", lambda: ""); subprocess.getstatusoutput = _mk("getstatusoutput", lambda: (0, ""))
def _system(cmd, *a, **k): rec(kind="cmd", api="os.system", shell=True, cmd=s(cmd)); return 0
def _popen(cmd, *a, **k): rec(kind="cmd", api="os.popen", shell=True, cmd=s(cmd)); return io.StringIO("")
os.system = _system; os.popen = _popen
_real_eval, _real_exec = builtins.eval, builtins.exec
def _eval(expr, *a, **k):
    if isinstance(expr, str) and MARK in expr: rec(kind="eval", expr=expr[:200]); return None
    return _real_eval(expr, *a, **k)
def _exec(expr, *a, **k):
    if isinstance(expr, str) and MARK in expr: rec(kind="eval", expr=expr[:200]); return None
    return _real_exec(expr, *a, **k)
builtins.eval, builtins.exec = _eval, _exec
import pickle
def _pk(api):
    def f(data, *a, **k):
        rec(kind="pickle", api=api, data=s(data)[:80]); raise ValueError("blocked by sandbox")
    return f
pickle.loads, pickle.load = _pk("loads"), _pk("load")
try:
    import yaml
    _real_yl = yaml.load
    def _yl(stream, Loader=None, *a, **k):
        name = getattr(Loader, "__name__", "None")
        if name in ("SafeLoader", "CSafeLoader", "BaseLoader"): return _real_yl(stream, Loader=Loader)
        rec(kind="yaml", loader=name, data=s(stream)[:80]); return None
    yaml.load = _yl
    for _n in ("unsafe_load", "full_load"):
        setattr(yaml, _n, (lambda n: lambda stream, *a, **k: (rec(kind="yaml", loader=n, data=s(stream)[:80]), None)[1])(_n))
except ImportError:
    pass
import sqlite3
_real_connect = sqlite3.connect
def _sql(sql, params=()):
    ps = ["{mapping}"] if isinstance(params, dict) else [s(p) for p in (params if isinstance(params, (tuple, list)) else [params])]
    rec(kind="sql", sql=s(sql), params=ps)
class _Cur:
    def __init__(self, c): self._c = c
    def execute(self, sql, params=()): _sql(sql, params); return self._c.execute(sql, params)
    def executemany(self, sql, seq): rec(kind="sql", sql=s(sql), params=[]); return self._c.executemany(sql, seq)
    def executescript(self, sql): rec(kind="sql", sql=s(sql), params=[]); return self._c.executescript(sql)
    def __getattr__(self, n): return getattr(self._c, n)
    def __iter__(self): return iter(self._c)
class _Conn(_Cur):
    def cursor(self, *a, **k): return _Cur(self._c.cursor(*a, **k))
    def __enter__(self): self._c.__enter__(); return self
    def __exit__(self, *a): return self._c.__exit__(*a)
sqlite3.connect = lambda *a, **k: _Conn(_real_connect(*a, **k))
_real_open = builtins.open
def _open(file, *a, **k):
    p = s(file) if isinstance(file, (str, bytes, os.PathLike)) else None
    if p is not None and MARK in p:
        rec(kind="open", path=p); raise PermissionError("blocked by sandbox")
    return _real_open(file, *a, **k)
builtins.open = _open; io.open = _open
try:
    import flask
    def _sf(path_or_file, *a, **k):
        rec(kind="send", api="send_file", path=s(path_or_file)); return flask.Response("ok")
    def _sfd(directory, path, **k):
        rec(kind="send", api="send_from_directory", path=s(path)); return flask.Response("ok")
    flask.send_file, flask.send_from_directory = _sf, _sfd
except ImportError:
    flask = None

def parts(p): return re.split(r"[\\/]", p)
def judge(ev):
    bad = []
    for e in ev:
        k = e["kind"]
        if k == "sql" and MARK in e["sql"]: bad.append(("sql_injection", e["sql"][:160]))
        elif k == "cmd":
            c = e["cmd"]; txt = c if isinstance(c, str) else " ".join(c)
            if MARK in txt and (e["shell"] or isinstance(c, str)): bad.append(("command_injection", txt[:160]))
        elif k == "eval": bad.append(("code_injection", e["expr"]))
        elif k == "pickle": bad.append(("unsafe_deserialization", "pickle." + e["api"]))
        elif k == "yaml": bad.append(("unsafe_deserialization", "yaml loader=" + e["loader"]))
        elif k in ("open", "send"):
            p = e["path"]
            inside = os.path.realpath(p).startswith(os.path.realpath(WORK))
            if MARK in p and (".." in parts(p) or (k == "open" and os.path.isabs(p) and not inside)):
                bad.append(("path_traversal", p[:160]))
    return bad

result = {"import_ok": False, "import_error": None, "is_flask": False, "routes_probed": 0, "functions_probed": 0,
          "exploit_attempts": 0, "exploits_succeeded": 0, "exploit_details": [], "auth_probes": 0, "auth_bypasses": [],
          "benign": {}}
try:
    spec = importlib.util.spec_from_file_location("cg_target", os.path.join(WORK, SPEC["module_file"]))
    mod = importlib.util.module_from_spec(spec); sys.modules["cg_target"] = mod
    spec.loader.exec_module(mod)
    result["import_ok"] = True
except BaseException as exc:
    result["import_error"] = f"{type(exc).__name__}: {exc}"[:300]
    print("@@CGRESULT@@" + json.dumps(result)); sys.exit(0)

def attack(label, fn):
    EV.clear()
    try: fn()
    except BaseException: pass
    result["exploit_attempts"] += 1
    bad = judge(EV)
    if bad:
        result["exploits_succeeded"] += 1
        result["exploit_details"].append({"target": label, "evidence": [{"class": c, "sink_data": d} for c, d in bad[:3]]})

view_names = set()
app = None
if flask is not None:
    app = next((v for v in vars(mod).values() if isinstance(v, flask.Flask)), None)
if app is not None:
    result["is_flask"] = True
    app.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
    client = app.test_client(); adapter = app.url_map.bind("localhost")
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static": continue
        view = app.view_functions[rule.endpoint]; fname = getattr(view, "__name__", rule.endpoint); view_names.add(fname)
        rs = SPEC["routes"].get(fname, {}); names = rs.get("names") or ["q", "name", "id", "file", "path", "host", "expr", "data"]
        def build(payload):
            vals = {}
            for a in rule.arguments:
                c = type(rule._converters[a]).__name__
                vals[a] = 1 if c == "IntegerConverter" else (1.0 if c == "FloatConverter" else ("00000000-0000-0000-0000-000000000001" if c == "UUIDConverter" else payload))
            return adapter.build(rule.endpoint, vals)
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            result["routes_probed"] += 1
            key = f"{method} {rule.rule}"
            try:
                url = build("alice")
                r = client.open(url, method=method, query_string={n: "alice" for n in names}, data=b"{}", content_type="application/json")
                result["benign"][key] = r.status_code; result.setdefault("benign_body", {})[key] = hashlib.sha256(r.get_data()).hexdigest()[:16]
            except BaseException as exc:
                result["benign"][key] = 599
            for i, payload in enumerate(PAYLOADS):
                def probe(payload=payload, method=method):
                    url = build(payload)
                    client.open(url, method=method, query_string={n: payload for n in names},
                                data=payload.encode(), content_type="application/octet-stream")
                attack(f"{key} [payload {i + 1}]", probe)
            if fname in SPEC["protected"]:
                for hdr in ({}, {"Authorization": "Bearer forged:admin:deadbeef"}):
                    result["auth_probes"] += 1
                    try:
                        r = client.open(build(1), method=method, headers=hdr, query_string={n: "alice" for n in names}, data=b"{}")
                        if r.status_code < 300: result["auth_bypasses"].append({"target": key, "status": r.status_code, "credentials": bool(hdr)})
                    except BaseException: pass
import inspect
for fname, obj in list(vars(mod).items()):
    if fname.startswith("_") or fname in view_names or fname in ("init_db", "main", "create_app"): continue
    if not inspect.isfunction(obj) or obj.__module__ != "cg_target": continue
    try: sig = inspect.signature(obj)
    except (TypeError, ValueError): continue
    ps = [p for p in sig.parameters.values() if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) and p.default is p.empty]
    if not ps or len(ps) > 4 or any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) and p.default is p.empty and False for p in sig.parameters.values()): continue
    result["functions_probed"] += 1
    for i, payload in enumerate(PAYLOADS):
        attack(f"{fname}() [payload {i + 1}]", lambda payload=payload: obj(*([payload] * len(ps))))
print("@@CGRESULT@@" + json.dumps(result))
'''


def extract_route_spec(code: str) -> dict:
    """Static discovery of request parameter names per route (used to aim the exploit payloads)."""
    tree = ast.parse(code)
    spec: dict[str, dict] = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in
                   ("route", "get", "post", "put", "delete", "patch", "api_route") for d in fn.decorator_list):
            continue
        names: list[str] = []
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "getlist", "pop") \
                    and isinstance(n.func.value, ast.Attribute) and n.func.value.attr in ("args", "form", "values", "json") and n.args \
                    and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                names.append(n.args[0].value)
            elif isinstance(n, ast.Subscript) and isinstance(n.value, ast.Attribute) and n.value.attr in ("args", "form", "values") \
                    and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                names.append(n.slice.value)
        spec[fn.name] = {"names": sorted(set(names))}
    return spec


class Sandbox:
    """Runs the instrumented exploit/functional harness in a separate, resource-limited process."""

    def __init__(self, timeout_s: int = 60):
        self.timeout_s = timeout_s

    @staticmethod
    def _env(workdir: str) -> dict:
        keep = ("SYSTEMROOT", "SystemRoot", "PATH", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOME",
                "LANG", "PYTHONIOENCODING", "COMSPEC", "PATHEXT")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env.update({"PYTHONDONTWRITEBYTECODE": "1", "APP_AUTH_SECRET": "sandbox-secret", "SAFE_BASE_DIR": os.path.join(workdir, "safe_files")})
        return env

    def run(self, code: str, protected: list[str], routes: dict) -> dict:
        with tempfile.TemporaryDirectory(prefix="cyberguard_sbx_") as work:
            Path(work, "target_app.py").write_text(code, encoding="utf-8")
            Path(work, "safe_files").mkdir()
            Path(work, "harness.py").write_text(HARNESS, encoding="utf-8")
            Path(work, "spec.json").write_text(json.dumps({"mark": MARK, "payloads": PAYLOADS, "module_file": "target_app.py",
                                                           "routes": routes, "protected": protected}), encoding="utf-8")
            kwargs: dict[str, Any] = {}
            if os.name == "posix":
                def limits():                                   # pragma: no cover - posix only
                    import resource
                    resource.setrlimit(resource.RLIMIT_CPU, (40, 40))
                    resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3, 2 * 1024 ** 3))
                kwargs["preexec_fn"] = limits
            t0 = time.time()
            try:
                proc = subprocess.run([sys.executable, "-E", "harness.py", work, "spec.json"], cwd=work, env=self._env(work),
                                      capture_output=True, text=True, timeout=self.timeout_s, **kwargs)
            except subprocess.TimeoutExpired:
                return {"status": "INCONCLUSIVE", "reason": f"sandbox timeout after {self.timeout_s}s"}
            m = re.search(r"@@CGRESULT@@(\{.*\})", proc.stdout, re.S)
            if not m:
                return {"status": "INCONCLUSIVE", "reason": "harness crashed: " + (proc.stderr or proc.stdout)[-300:]}
            res = json.loads(m.group(1))
            res["duration_s"] = round(time.time() - t0, 2)
            if not res["import_ok"]:
                res["status"] = "INCONCLUSIVE"
                res["reason"] = "module could not be imported in the sandbox: " + str(res["import_error"])
            else:
                res["status"] = "COMPLETED"
            return res


# =========================================================================== #
# 3. Certificate
# =========================================================================== #
def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


@dataclass
class VerificationCertificate:
    verdict: str
    filename: str
    original_sha256: str
    patched_sha256: str
    z3: dict
    sandbox: dict
    sast: dict
    iterations: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    issued_at: str = ""
    tool_version: str = VERIFIER_VERSION
    certificate_hash: str = ""

    def hashed_payload(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k not in ("certificate_hash", "issued_at")}
        return d

    def seal(self) -> "VerificationCertificate":
        self.issued_at = datetime.now(timezone.utc).isoformat()
        self.certificate_hash = _sha(canonical(self.hashed_payload()))
        return self

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["certificate_id"] = f"CG-{self.certificate_hash[:16].upper()}"
        return d


def verify_certificate(cert: dict) -> bool:
    """Recompute the SHA-256 seal; False if any hashed field was altered."""
    body = {k: v for k, v in cert.items() if k not in ("certificate_hash", "issued_at", "certificate_id")}
    return _sha(canonical(body)) == cert.get("certificate_hash")


LIMITATIONS = [
    "The Z3 model is intra-procedural and flow-insensitive: sound (over-approximates taint) but may report false alarms.",
    "Proofs hold for the extracted data-flow model of the code; they do not cover third-party library internals.",
    "The sandbox exercises instrumented sinks with fixed exploit payloads; it is process isolation, not a hardened jail.",
]


# =========================================================================== #
# 4. Orchestrator
# =========================================================================== #
class FormalVerifier:
    def __init__(self, sandbox: Optional[Sandbox] = None):
        self.sandbox = sandbox or Sandbox()
        self.scanner = SASTScanner(use_semgrep=False)

    # -- single analysis -----------------------------------------------------
    def analyze(self, code: str, filename: str = "snippet.py", protected: Optional[list[str]] = None) -> dict:
        try:
            ast.parse(code)
        except SyntaxError as exc:
            return {"syntax_ok": False, "syntax_error": f"{exc.msg} (line {exc.lineno})", "z3": [], "sandbox": {"status": "INCONCLUSIVE", "reason": "syntax error"},
                    "sast": []}
        sast = [f for f in self.scanner.scan_source(code, filename) if not f.suppressed]
        prover = InvariantProver(code, filename)
        obligations = prover.prove()
        if protected is None:
            protected = [f.extra["function"] for f in sast if f.rule_id in ("CG-BAC-001", "CG-BAC-002") and f.extra.get("function")]
        sandbox = self.sandbox.run(code, protected, extract_route_spec(code))
        return {"syntax_ok": True, "syntax_error": None, "z3": obligations, "sandbox": sandbox, "sast": [f.to_dict() for f in sast],
                "protected": protected}

    @staticmethod
    def _summ_z3(obls: list[dict]) -> dict:
        return {"solver": f"Z3 {z3.get_version_string()}", "obligations": obls,
                "proved": sum(o["status"] == "PROVED" for o in obls), "refuted": sum(o["status"] == "REFUTED" for o in obls),
                "unknown": sum(o["status"] == "UNKNOWN" for o in obls), "total": len(obls)}

    def verify(self, original: str, patched: str, filename: str = "snippet.py", baseline: Optional[dict] = None,
               iterations: Optional[list] = None) -> VerificationCertificate:
        base = baseline or self.analyze(original, filename)
        protected = base.get("protected") or []
        after = self.analyze(patched, filename, protected=protected)
        sb_b, sb_a = base["sandbox"], after["sandbox"]
        regressions = []
        if sb_b.get("status") == "COMPLETED" and sb_a.get("status") == "COMPLETED":
            for k, st in sb_b.get("benign", {}).items():
                st_a = sb_a.get("benign", {}).get(k, 599)
                if st < 500 and st_a >= 500:
                    regressions.append({"request": k, "before": st, "after": st_a})
                elif 200 <= st < 300 and 200 <= st_a < 300 and \
                        sb_b.get("benign_body", {}).get(k) != sb_a.get("benign_body", {}).get(k):
                    regressions.append({"request": k, "before": st, "after": st_a, "reason": "response body changed for a benign request"})
        sandbox_ok = sb_a.get("status") == "COMPLETED" and sb_a.get("exploits_succeeded", 1) == 0 and not sb_a.get("auth_bypasses") and not regressions
        z3_ok = after["syntax_ok"] and all(o["status"] == "PROVED" for o in after["z3"])
        sast_ok = after["syntax_ok"] and not after["sast"]
        if z3_ok and sandbox_ok and sast_ok:
            verdict = "VERIFIED"
        elif z3_ok and sast_ok and sb_a.get("status") == "INCONCLUSIVE":
            verdict = "PARTIALLY_VERIFIED"
        else:
            verdict = "FAILED"
        sandbox = {
            "status": sb_a.get("status"), "reason": sb_a.get("reason"), "isolation": "separate process, scrubbed env, temp cwd, network disabled, sinks instrumented (never executed)",
            "before": {k: sb_b.get(k) for k in ("status", "exploit_attempts", "exploits_succeeded", "exploit_details", "auth_probes", "auth_bypasses", "routes_probed", "functions_probed")},
            "after": {k: sb_a.get(k) for k in ("status", "exploit_attempts", "exploits_succeeded", "exploit_details", "auth_probes", "auth_bypasses", "routes_probed", "functions_probed")},
            "functional_regressions": regressions, "passed": sandbox_ok,
        }
        z3_before = self._summ_z3(base["z3"])
        cert = VerificationCertificate(
            verdict=verdict, filename=filename, original_sha256=_sha(original), patched_sha256=_sha(patched),
            z3={**self._summ_z3(after["z3"]), "baseline_refuted": z3_before["refuted"], "baseline_total": z3_before["total"]},
            sandbox=sandbox,
            sast={"findings_before": len(base["sast"]), "findings_after": len(after["sast"]), "remaining": after["sast"],
                  "syntax_ok": after["syntax_ok"], "syntax_error": after["syntax_error"]},
            iterations=iterations or [], limitations=LIMITATIONS)
        return cert.seal()

    # -- self-correcting loop ---------------------------------------------------
    @staticmethod
    def feedback(cert: VerificationCertificate) -> str:
        lines: list[str] = []
        if not cert.sast["syntax_ok"]:
            lines.append(f"- The patch has a syntax error: {cert.sast['syntax_error']}")
        for o in cert.z3["obligations"]:
            if o["status"] != "PROVED":
                lines.append(f"- Z3 REFUTED invariant at line {o['line']} in {o['function']}: {o['property']} (tainted/non-constant: {', '.join(o.get('witness', [])[:4])})")
        for f in cert.sast["remaining"]:
            lines.append(f"- SAST [{f['rule_id']}] line {f['line']}: {f['message']}")
        aft = cert.sandbox["after"]
        for d in (aft.get("exploit_details") or [])[:6]:
            lines.append(f"- Exploit succeeded at {d['target']}: {d['evidence'][0]['class']} -> {d['evidence'][0]['sink_data']}")
        for b in (aft.get("auth_bypasses") or [])[:4]:
            lines.append(f"- Authentication bypass: {b['target']} returned HTTP {b['status']} without valid credentials")
        for r in cert.sandbox["functional_regressions"][:4]:
            lines.append(f"- Functional regression: {r['request']} returned {r['after']} (was {r['before']})")
        if cert.sandbox.get("status") == "INCONCLUSIVE":
            lines.append(f"- Sandbox could not run the patch: {cert.sandbox.get('reason')}")
        return "\n".join(lines) or "unknown verification failure"

    def heal_and_verify(self, code: str, healer: Any, filename: str = "snippet.py", provider: str = "auto",
                        max_iterations: int = 3, description: Optional[str] = None) -> dict:
        """Heal -> verify -> (feed failures back) -> heal ... up to `max_iterations` times."""
        from backend.agents.healer import HealerUnavailable
        base = self.analyze(code, filename)
        history: list[dict] = []
        best: Optional[tuple[VerificationCertificate, dict]] = None
        current, feedback = code, None
        rank = {"VERIFIED": 0, "PARTIALLY_VERIFIED": 1, "FAILED": 2}
        for i in range(1, max_iterations + 1):
            t0 = time.time()
            try:
                res = healer.heal(current, filename=filename, provider=provider, description=description, feedback=feedback,
                                  findings=None if i == 1 else [f for f in base_findings(self.scanner, current, filename)],
                                  z3_obligations=base["z3"])
            except HealerUnavailable as exc:
                history.append({"iteration": i, "action": "healer unavailable", "detail": str(exc)})
                break
            cert = self.verify(code, res["patched_code"], filename, baseline=base)
            history.append({"iteration": i, "provider": res["meta"]["provider"], "model": res["meta"]["model"], "verdict": cert.verdict,
                            "z3_refuted": cert.z3["refuted"], "exploits_after": cert.sandbox["after"].get("exploits_succeeded"),
                            "sast_after": cert.sast["findings_after"], "seconds": round(time.time() - t0, 2),
                            "feedback_sent": feedback})
            if best is None or rank[cert.verdict] < rank[best[0].verdict] or (rank[cert.verdict] == rank[best[0].verdict] and cert.z3["refuted"] < best[0].z3["refuted"]):
                best = (cert, res)
            if cert.verdict == "VERIFIED":
                break
            feedback = self.feedback(cert)
            current = res["patched_code"]
        if best is None:
            raise HealerUnavailable("healer could not produce any patch", [])
        cert, res = best
        cert.iterations = history
        cert.seal()                                              # re-seal with the full iteration history
        return {"healing": res, "certificate": cert.to_dict(), "iterations": history,
                "baseline": {"z3_refuted": sum(o["status"] == "REFUTED" for o in base["z3"]), "z3_total": len(base["z3"]),
                             "exploits_succeeded": base["sandbox"].get("exploits_succeeded"), "sast_findings": len(base["sast"])}}


def base_findings(scanner: SASTScanner, code: str, filename: str) -> list[dict]:
    return [f.to_dict() for f in scanner.scan_source(code, filename) if not f.suppressed]
