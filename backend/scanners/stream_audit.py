"""
Disk-streaming helpers for very large uploads (up to 1 GB) and local-folder audits.

* stream_to_tempfile()   - copy an incoming byte stream to a private temp file in bounded chunks (never the whole body in RAM)
* check_local_folder()   - validate a user-supplied folder path (absolute, exists, not a drive root / system / credential folder)
* iter_folder_entries()  - walk a folder lazily: skips heavy non-code directories, media, symlinks/junctions; yields only audit-relevant files
* is_relevant()/SKIP_DIRS/MEDIA_EXT - shared filtering rules (also used for ZIP members)
* results store          - patched archives are written to data/results/<id>.zip and served by id (not held in memory)
"""
from __future__ import annotations

import os
import re
import secrets
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024            # 1 GB
CHUNK = 1024 * 1024

SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "bower_components", "venv", ".venv", "env", "virtualenv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", "site-packages", "dist", "build", ".next", ".nuxt", ".idea", ".vscode", ".gradle", ".terraform", ".cache",
             "coverage", "$recycle.bin", "system volume information"}
MEDIA_EXT = {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".mpg", ".mpeg", ".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a",
             ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".ico", ".psd", ".ai", ".svg", ".iso", ".img", ".dmg", ".vmdk", ".vhd",
             ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".map", ".psb", ".blend", ".fbx", ".obj", ".db", ".sqlite", ".sqlite3", ".bak", ".log"}
CODE_EXT = {".py", ".pyc", ".exe", ".dll", ".so", ".elf", ".js", ".jsx", ".ts", ".tsx", ".html", ".htm", ".mjs", ".cjs", ".vue", ".json", ".yaml", ".yml", ".txt"}
BINARY_EXT = {".pyc", ".exe", ".dll", ".so", ".elf"}
MAX_CODE_FILE = 4 * 1024 * 1024
MAX_BINARY_FILE = 25 * 1024 * 1024
BLOCKED_TOP_WIN = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin", "system volume information"}
BLOCKED_TOP_POSIX = {"etc", "proc", "sys", "dev", "boot", "bin", "sbin", "lib", "lib64", "usr", "var", "run", "root", "system", "library"}
BLOCKED_ANYWHERE = {".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker"}


class UploadTooLarge(ValueError):
    pass


def ext_of(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return ("." + base.rsplit(".", 1)[-1]) if "." in base else ""


def is_media(name: str) -> bool:
    low = name.lower()
    return ext_of(low) in MEDIA_EXT or low.endswith((".min.js", ".min.css", ".bundle.js", ".chunk.js"))


def is_relevant(name: str) -> bool:
    """Only these files are ever read: code, bytecode, binaries, dependency manifests and spec-like JSON/YAML."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if is_media(base):
        return False
    if base == "package.json" or re.fullmatch(r"requirements[\w.\-]*\.txt", base):
        return True
    e = ext_of(base)
    return e in CODE_EXT and e != ".txt"


def size_cap(name: str) -> int:
    return MAX_BINARY_FILE if ext_of(name) in BINARY_EXT else MAX_CODE_FILE


# --------------------------------------------------------------------------- uploads
class TempUpload:
    """Private temp file that receives an upload chunk by chunk (sync or async callers) with a hard size cap."""

    def __init__(self, suffix: str = ".upload", max_bytes: int = MAX_UPLOAD_BYTES):
        self.dir = Path(tempfile.mkdtemp(prefix="cg_up_"))                 # mode 0700 on POSIX
        safe_suffix = re.sub(r"[^A-Za-z0-9.]", "", suffix)[:12] or ".upload"
        self.path = self.dir / f"payload{safe_suffix}"
        self.max_bytes, self.size = max_bytes, 0
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        self._fh = os.fdopen(fd, "wb")

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.max_bytes:
            raise UploadTooLarge(f"upload exceeds the {self.max_bytes // 1024 // 1024} MB limit")
        self._fh.write(chunk)

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def discard(self) -> None:
        self.close()
        cleanup_dir(self.dir)


def stream_to_tempfile(chunks: Iterable[bytes], max_bytes: int = MAX_UPLOAD_BYTES, suffix: str = ".upload") -> tuple[Path, Path, int]:
    """Write chunks to <private tmp dir>/payload<suffix>.  Returns (dir, file, size).  Caller removes the dir."""
    up = TempUpload(suffix, max_bytes)
    try:
        for chunk in chunks:
            up.write(chunk)
        up.close()
        if up.size == 0:
            raise ValueError("empty upload")
    except BaseException:
        up.discard()
        raise
    return up.dir, up.path, up.size


def cleanup_dir(d: Path) -> None:
    import shutil
    shutil.rmtree(d, ignore_errors=True)


# --------------------------------------------------------------------------- local folders
def check_local_folder(path: str) -> Path:
    raw = (path or "").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("enter a folder path, e.g. D:\\MyWebsite")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise ValueError("use an absolute folder path (e.g. D:\\MyWebsite or /home/me/site)")
    try:
        rp = p.resolve(strict=True)
    except (FileNotFoundError, OSError):
        raise ValueError(f"folder not found: {raw}")
    if not rp.is_dir():
        raise ValueError("path is a file, not a folder (use the upload box for single files)")
    if rp.parent == rp:
        raise ValueError("refusing to scan an entire drive / filesystem root - choose a project folder")
    try:
        if rp == Path.home().resolve():
            raise ValueError("refusing to scan the whole home folder - choose a project folder")
    except RuntimeError:
        pass
    parts = [x.lower() for x in rp.parts[1:]]
    if parts and (parts[0] in BLOCKED_TOP_WIN or (os.name != "nt" and parts[0] in BLOCKED_TOP_POSIX)):
        raise ValueError(f"refusing to scan the system folder '{rp.parts[1]}'")
    if any(x in BLOCKED_ANYWHERE for x in parts):
        raise ValueError("refusing to scan a credential folder (.ssh/.aws/...)")
    return rp


def _inside(root: Path, p: str) -> bool:
    try:
        return os.path.commonpath([str(root), os.path.realpath(p)]) == str(root)
    except ValueError:
        return False


def iter_folder_entries(root: Path, stats: dict, deadline: Optional[float] = None) -> Iterator[tuple[str, str, int]]:
    """Yield (posix_relative_path, absolute_path, size) of audit-relevant files.  `stats` collects skip counters."""
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if deadline and time.time() > deadline:
            stats["truncated"] = "time budget reached"
            return
        keep = []
        for d in sorted(dirnames):
            full = os.path.join(dirpath, d)
            if d.lower() in SKIP_DIRS:
                stats["skipped_dirs"] = stats.get("skipped_dirs", 0) + 1
            elif os.path.islink(full) or not _inside(root, full):
                stats["skipped_links"] = stats.get("skipped_links", 0) + 1
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            stats["seen"] = stats.get("seen", 0) + 1
            if os.path.islink(full) or not _inside(root, full):
                stats["skipped_links"] = stats.get("skipped_links", 0) + 1
                continue
            if is_media(fn):
                stats["skipped_media"] = stats.get("skipped_media", 0) + 1
                continue
            if not is_relevant(fn):
                stats["skipped_other"] = stats.get("skipped_other", 0) + 1
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            yield PurePosixPath(os.path.relpath(full, root).replace(os.sep, "/")).as_posix(), full, size


# --------------------------------------------------------------------------- results store (patched archives)
def results_dir() -> Path:
    d = PROJECT_ROOT / "data" / "results"
    d.mkdir(parents=True, exist_ok=True)
    return d


def new_result_file(suffix: str = ".zip") -> tuple[str, Path]:
    cleanup_results()
    rid = secrets.token_hex(16)
    return rid, results_dir() / f"{rid}{suffix}"


def result_path(rid: str) -> Optional[Path]:
    if not re.fullmatch(r"[0-9a-f]{32}", rid or ""):
        return None
    p = results_dir() / f"{rid}.zip"
    return p if p.is_file() else None


def cleanup_results(max_age_s: int = 4 * 3600) -> None:
    try:
        for f in results_dir().glob("*.zip"):
            if time.time() - f.stat().st_mtime > max_age_s:
                f.unlink(missing_ok=True)
    except OSError:
        pass
