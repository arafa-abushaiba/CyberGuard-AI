"""
Builds the binary / archive demo samples in demo_samples/ (stdlib only).

    vulnerable_compiled.pyc            compiled from vulnerable_compiled_source.py with THIS interpreter
                                       (bytecode is Python-version specific, so it is rebuilt whenever the magic number differs)
    vulnerable_fullstack_project.zip   Flask + React + OpenAPI + requirements.txt + package.json (+ decoy node_modules / media to show skipping)

The sources are only compiled / zipped - never executed.  Idempotent and safe to call on every start.
"""
from __future__ import annotations

import importlib.util
import io
import py_compile
import struct
import zipfile
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "demo_samples"
PACKAGE_JSON = """{
  "name": "shop-frontend",
  "version": "1.0.0",
  "description": "DEMO - deliberately outdated dependencies",
  "dependencies": {
    "react": "17.0.2",
    "lodash": "4.17.15",
    "axios": "0.21.0",
    "minimist": "1.2.5",
    "node-fetch": "2.6.0",
    "jsonwebtoken": "8.5.1"
  }
}
"""
README = "# Demo full-stack project (CyberGuard AI)\nFlask API + React UI + OpenAPI spec.  Every file is intentionally vulnerable.\n"
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def ensure_pyc() -> Path:
    src, out = DEMO / "vulnerable_compiled_source.py", DEMO / "vulnerable_compiled.pyc"
    magic = importlib.util.MAGIC_NUMBER[:2]
    if not out.exists() or out.read_bytes()[:2] != magic:
        py_compile.compile(str(src), cfile=str(out), doraise=True, optimize=-1)
    return out


def pyc_matches_interpreter() -> bool:
    p = DEMO / "vulnerable_compiled.pyc"
    return p.exists() and p.read_bytes()[:2] == importlib.util.MAGIC_NUMBER[:2]


def build_zip_bytes() -> bytes:
    files = {
        "shop/backend/app.py": (DEMO / "vulnerable_app.py").read_bytes(),
        "shop/backend/requirements.txt": (DEMO / "vulnerable_requirements.txt").read_bytes(),
        "shop/api/openapi.yaml": (DEMO / "vulnerable_openapi.yaml").read_bytes(),
        "shop/frontend/src/UserProfile.jsx": (DEMO / "vulnerable_react.jsx").read_bytes(),
        "shop/frontend/package.json": PACKAGE_JSON.encode(),
        "shop/README.md": README.encode(),
        "shop/frontend/node_modules/left-pad/index.js": b"module.exports = function leftPad(s){ return eval(s); };\n",   # skipped (heavy dir)
        "shop/frontend/public/intro.mp4": b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 2048,                                   # skipped (media)
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()):
            zi = zipfile.ZipInfo(name, FIXED_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    return buf.getvalue()


def ensure_zip() -> Path:
    out = DEMO / "vulnerable_fullstack_project.zip"
    data = build_zip_bytes()
    if not out.exists() or out.read_bytes() != data:
        out.write_bytes(data)
    return out


def ensure_demo_assets() -> dict[str, str]:
    try:
        return {"pyc": str(ensure_pyc()), "zip": str(ensure_zip())}
    except OSError as exc:           # read-only folder: the UI falls back to building the samples in memory
        return {"error": str(exc)}


if __name__ == "__main__":
    print(ensure_demo_assets())
