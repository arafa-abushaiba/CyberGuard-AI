"""
Autonomous Reverse-Engineering Agent (REA-style) - static binary & bytecode triage.

Supports PE (.exe/.dll), ELF (.so/.elf) and compiled Python (.pyc).  Pure Python, no third-party
parsers.  THE SAMPLE IS NEVER EXECUTED: PE/ELF are parsed with `struct`; .pyc code objects are
deserialised (marshal) and disassembled (dis) inside a separate `python -I` subprocess with a
timeout, because marshal is not hardened against hostile input.

Pipeline
    1. identify format + hashes
    2. header / section triage (entropy, W^X sections, packer signatures, ASLR/DEP/CFG/RELRO/NX/canary)
    3. import extraction -> dangerous native sinks (strcpy, sprintf, system, WinExec, eval, ...)
    4. string extraction (ASCII + UTF-16LE) -> URLs / IPs / C2 indicators / hard-coded secrets (masked)
    5. Python bytecode: disassembly + dangerous-call detection + obfuscation loaders
    6. risk score + AI decompilation / remediation report (Gemini -> Groq -> deterministic template)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from backend.ai_common import BILINGUAL_INSTRUCTIONS, EXTENDED_SCHEMA_INSTRUCTIONS, default_extended, extract_ar_fields, parse_extended
from backend.rag.enrich import kev_matches_for, kev_prompt_block

SUPPORTED_EXT = {".exe", ".dll", ".so", ".elf", ".pyc"}
MAX_BYTES = 25 * 1024 * 1024
HIGH_ENTROPY = 7.2           # >= 7.2 bits/byte in code => compressed / encrypted
PACKER_SECTIONS = {"upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".upx0": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
                   ".themida": "Themida", ".winlice": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".petite": "Petite",
                   ".nsp0": "NsPack", ".nsp1": "NsPack", ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".enigma1": "Enigma",
                   ".perplex": "PELock", "pec1": "PECompact", "pec2": "PECompact"}

# name -> (CWE, severity, why, fix)
NATIVE_SINKS: dict[str, tuple[str, str, str, str]] = {
    "gets": ("CWE-242", "CRITICAL", "Reads unbounded input into a buffer (always exploitable).", "Use fgets(buf, sizeof buf, stdin)."),
    "strcpy": ("CWE-120", "HIGH", "Unbounded copy -> stack/heap buffer overflow.", "Use strlcpy / snprintf or length-checked memcpy."),
    "strcat": ("CWE-120", "HIGH", "Unbounded concatenation -> buffer overflow.", "Use strlcat / snprintf."),
    "wcscpy": ("CWE-120", "HIGH", "Unbounded wide copy.", "Use wcsncpy_s / StringCchCopy."),
    "lstrcpy": ("CWE-120", "HIGH", "Unbounded copy (Win32).", "Use StringCchCopy."),
    "lstrcpyA": ("CWE-120", "HIGH", "Unbounded copy (Win32).", "Use StringCchCopy."),
    "lstrcpyW": ("CWE-120", "HIGH", "Unbounded copy (Win32).", "Use StringCchCopy."),
    "sprintf": ("CWE-120", "HIGH", "Unbounded formatted write.", "Use snprintf with sizeof(buf)."),
    "vsprintf": ("CWE-120", "HIGH", "Unbounded formatted write.", "Use vsnprintf."),
    "wsprintfA": ("CWE-120", "HIGH", "Unbounded formatted write (Win32).", "Use StringCchPrintf."),
    "wsprintfW": ("CWE-120", "HIGH", "Unbounded formatted write (Win32).", "Use StringCchPrintf."),
    "scanf": ("CWE-120", "MEDIUM", "%s without width overflows.", "Use field widths or fgets + sscanf."),
    "sscanf": ("CWE-120", "MEDIUM", "%s without width overflows.", "Use field widths."),
    "strncpy": ("CWE-170", "LOW", "May leave the buffer unterminated.", "Use strlcpy or terminate explicitly."),
    "memcpy": ("CWE-119", "LOW", "Unchecked length can overflow.", "Validate the length against the destination size."),
    "system": ("CWE-78", "CRITICAL", "Runs a shell command line -> command injection.", "Use execve with an argv array and an allow-list."),
    "popen": ("CWE-78", "HIGH", "Runs a shell command line.", "Use fork/execve with an argv array."),
    "execl": ("CWE-78", "MEDIUM", "Process execution.", "Validate every argument; avoid PATH lookup variants."),
    "execlp": ("CWE-78", "HIGH", "Process execution through PATH lookup.", "Use absolute paths."),
    "execv": ("CWE-78", "MEDIUM", "Process execution.", "Validate arguments."),
    "execve": ("CWE-78", "MEDIUM", "Process execution.", "Validate arguments."),
    "WinExec": ("CWE-78", "CRITICAL", "Runs a command line (legacy API) -> command injection.", "Use CreateProcess with a quoted application path."),
    "ShellExecuteA": ("CWE-78", "HIGH", "Shell execution of attacker-influenced strings.", "Validate path / verb; avoid user-controlled parameters."),
    "ShellExecuteW": ("CWE-78", "HIGH", "Shell execution of attacker-influenced strings.", "Validate path / verb; avoid user-controlled parameters."),
    "ShellExecuteExA": ("CWE-78", "HIGH", "Shell execution.", "Validate path / verb."),
    "ShellExecuteExW": ("CWE-78", "HIGH", "Shell execution.", "Validate path / verb."),
    "CreateProcessA": ("CWE-78", "MEDIUM", "Process creation.", "Pass lpApplicationName and quote paths."),
    "CreateProcessW": ("CWE-78", "MEDIUM", "Process creation.", "Pass lpApplicationName and quote paths."),
    "URLDownloadToFileA": ("CWE-494", "HIGH", "Downloads and drops a file (typical dropper API).", "Verify signatures/hashes of anything downloaded."),
    "URLDownloadToFileW": ("CWE-494", "HIGH", "Downloads and drops a file (typical dropper API).", "Verify signatures/hashes of anything downloaded."),
    "VirtualAllocEx": ("CWE-94", "HIGH", "Allocates memory in another process (injection).", "Review why remote allocation is needed."),
    "WriteProcessMemory": ("CWE-94", "HIGH", "Writes into another process (injection).", "Review; EDR should alert."),
    "CreateRemoteThread": ("CWE-94", "HIGH", "Starts a thread in another process (injection).", "Review; EDR should alert."),
    "SetWindowsHookExA": ("CWE-1021", "MEDIUM", "Global hooks (keylogging pattern).", "Review purpose."),
    "SetWindowsHookExW": ("CWE-1021", "MEDIUM", "Global hooks (keylogging pattern).", "Review purpose."),
    "GetAsyncKeyState": ("CWE-200", "MEDIUM", "Polls the keyboard (keylogger pattern).", "Review purpose."),
    "IsDebuggerPresent": ("CWE-693", "LOW", "Anti-debugging.", "Often a sign of protection or evasion."),
    "CheckRemoteDebuggerPresent": ("CWE-693", "LOW", "Anti-debugging.", "Often a sign of protection or evasion."),
    "LoadLibraryA": ("CWE-427", "LOW", "Dynamic DLL loading (search-order hijack if path not absolute).", "Use full paths / LOAD_LIBRARY_SEARCH_SYSTEM32."),
    "LoadLibraryW": ("CWE-427", "LOW", "Dynamic DLL loading.", "Use full paths / LOAD_LIBRARY_SEARCH_SYSTEM32."),
    "dlopen": ("CWE-427", "LOW", "Dynamic library loading.", "Use absolute paths."),
    "mktemp": ("CWE-377", "MEDIUM", "Predictable temp file name (race).", "Use mkstemp."),
    "tmpnam": ("CWE-377", "MEDIUM", "Predictable temp file name (race).", "Use mkstemp."),
    "rand": ("CWE-338", "LOW", "Not cryptographically secure.", "Use getrandom / BCryptGenRandom."),
    "setuid": ("CWE-250", "LOW", "Privilege change; check return value.", "Check errors; drop privileges permanently."),
    "ptrace": ("CWE-693", "LOW", "Anti-debugging / injection primitive.", "Review purpose."),
    "mprotect": ("CWE-119", "LOW", "Changes page protections (W^X violations when RWX).", "Avoid RWX mappings."),
    "VirtualProtect": ("CWE-119", "LOW", "Changes page protections (shellcode loaders).", "Avoid RWX mappings."),
    "InternetOpenUrlA": ("CWE-918", "LOW", "Network fetch.", "Pin hosts and validate certificates."),
    "InternetOpenUrlW": ("CWE-918", "LOW", "Network fetch.", "Pin hosts and validate certificates."),
    "eval": ("CWE-95", "CRITICAL", "Evaluates a string as code.", "Never eval untrusted input; use ast.literal_eval / a parser."),
    "exec": ("CWE-95", "CRITICAL", "Executes a string as code.", "Remove dynamic execution."),
    "compile": ("CWE-95", "MEDIUM", "Compiles a string to code (loader pattern).", "Avoid compiling runtime-supplied strings."),
    "__import__": ("CWE-470", "MEDIUM", "Dynamic import by name.", "Use an allow-list of module names."),
}
# Python bytecode: dotted or bare names -> (CWE, severity, why)
PY_DANGEROUS: dict[str, tuple[str, str, str]] = {
    "eval": ("CWE-95", "CRITICAL", "Evaluates a string as code."), "exec": ("CWE-95", "CRITICAL", "Executes a string as code."),
    "compile": ("CWE-95", "MEDIUM", "Compiles a string to code."), "__import__": ("CWE-470", "MEDIUM", "Dynamic import."),
    "system": ("CWE-78", "CRITICAL", "os.system shell command."), "popen": ("CWE-78", "HIGH", "os.popen shell command."),
    "Popen": ("CWE-78", "HIGH", "subprocess.Popen."), "check_output": ("CWE-78", "MEDIUM", "subprocess.check_output."),
    "call": ("CWE-78", "LOW", "subprocess.call."), "run": ("CWE-78", "LOW", "subprocess.run."),
    "loads": ("CWE-502", "HIGH", "pickle/marshal/yaml loads - unsafe deserialisation when the data is untrusted."),
    "load": ("CWE-502", "MEDIUM", "pickle/marshal/yaml load."), "b64decode": ("CWE-506", "MEDIUM", "base64 decode (payload decoding)."),
    "decompress": ("CWE-506", "MEDIUM", "zlib/gzip decompress (payload unpacking)."), "fernet": ("CWE-506", "MEDIUM", "Fernet decryption."),
    "socket": ("CWE-918", "LOW", "Raw sockets."), "urlopen": ("CWE-918", "LOW", "HTTP fetch."), "CDLL": ("CWE-111", "MEDIUM", "ctypes native call."),
    "WinDLL": ("CWE-111", "MEDIUM", "ctypes native call."), "getenv": ("CWE-526", "LOW", "Reads environment variables."),
    "startfile": ("CWE-78", "MEDIUM", "os.startfile."), "chmod": ("CWE-732", "LOW", "Changes permissions."),
    "remove": ("CWE-73", "LOW", "Deletes files."), "rmtree": ("CWE-73", "MEDIUM", "Recursive delete."),
}
SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
    ("Hard-coded credential", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*['\"]?([^\s'\"<>]{6,64})")),
    ("Discord webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w\-]+")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
]
URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s'\"<>\\\x00-\x1f]{4,200}")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b")
SUSPICIOUS_HOSTS = ("pastebin.com", "paste.ee", "transfer.sh", "ngrok", "discord.com/api/webhooks", "discordapp.com/api/webhooks",
                    "api.telegram.org/bot", "githubusercontent.com", "anonfiles", "duckdns.org", "no-ip", "serveo.net", "trycloudflare.com")
SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".onion", ".ru", ".su", ".zip", ".mov")
PY_MAGIC_VERSIONS = [(3394, "3.7"), (3413, "3.8"), (3425, "3.9"), (3439, "3.10"), (3495, "3.11"), (3531, "3.12"), (3571, "3.13"), (3627, "3.14")]
SEV_W = {"CRITICAL": 18, "HIGH": 9, "MEDIUM": 4, "LOW": 1}


# --------------------------------------------------------------------------- helpers
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 3)


def hashes(data: bytes) -> dict[str, str]:
    return {"md5": hashlib.md5(data, usedforsecurity=False).hexdigest(), "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def extract_strings(data: bytes, min_len: int = 5, limit: int = 4000) -> list[str]:
    out: list[str] = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append(m.group().decode("ascii"))
        if len(out) >= limit:
            return out
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        out.append(m.group().decode("utf-16le", "ignore"))
        if len(out) >= limit * 2:
            break
    return out


def mask(secret: str) -> str:
    return secret[:4] + "***" + f" ({len(secret)} chars)" if len(secret) > 8 else "***"


def redact(text: str) -> str:
    """Mask secrets in any text that leaves the scanner (reports, UI, LLM prompts)."""
    for label, pat in SECRET_PATTERNS:
        if label == "Hard-coded credential":
            text = pat.sub(lambda m: m.group(0).replace(m.group(1), mask(m.group(1))), text)
        else:
            text = pat.sub(lambda m: mask(m.group(0)), text)
    return text


def py_version_from_magic(magic: int) -> str:
    for upper, name in PY_MAGIC_VERSIONS:
        if magic <= upper:
            return name if magic > 3350 else "<=3.6"
    return ">=3.14"


def detect_format(data: bytes, filename: str = "") -> str:
    if data[:2] == b"MZ":
        return "PE"
    if data[:4] == b"\x7fELF":
        return "ELF"
    if len(data) > 8 and data[2:4] == b"\r\n" and filename.lower().endswith(".pyc"):
        return "PYC"
    if len(data) > 8 and data[2:4] == b"\r\n" and struct.unpack("<H", data[:2])[0] > 3000:
        return "PYC"
    return "UNKNOWN"


# --------------------------------------------------------------------------- PE
def parse_pe(data: bytes) -> dict[str, Any]:
    if len(data) < 0x40:
        raise ValueError("file too small for a PE image")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("missing PE signature")
    machine, nsec, _, _, _, size_opt, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe32plus = magic == 0x20B
    entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q", data, opt + 24)[0] if pe32plus else struct.unpack_from("<I", data, opt + 28)[0]
    dll_chars = struct.unpack_from("<H", data, opt + 70)[0]
    dd_off = opt + (112 if pe32plus else 96)
    ndd = struct.unpack_from("<I", data, dd_off - 4)[0]
    dirs = [struct.unpack_from("<II", data, dd_off + 8 * i) for i in range(min(ndd, 16)) if dd_off + 8 * i + 8 <= len(data)]
    sec_off = opt + size_opt
    sections = []
    for i in range(min(nsec, 96)):
        o = sec_off + 40 * i
        if o + 40 > len(data):
            break
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        flags = struct.unpack_from("<I", data, o + 36)[0]
        raw = data[rptr:rptr + rsize]
        sections.append({"name": name, "virtual_address": vaddr, "virtual_size": vsize, "raw_size": rsize, "raw_offset": rptr,
                         "entropy": entropy(raw), "executable": bool(flags & 0x20000000), "writable": bool(flags & 0x80000000),
                         "readable": bool(flags & 0x40000000), "flags": hex(flags)})

    def rva2off(rva: int) -> Optional[int]:
        for s in sections:
            if s["virtual_address"] <= rva < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
                return s["raw_offset"] + rva - s["virtual_address"]
        return rva if rva < len(data) and not sections else None

    def cstr(off: Optional[int], limit: int = 256) -> str:
        if off is None or off >= len(data):
            return ""
        end = data.find(b"\0", off, off + limit)
        return data[off:end if end != -1 else off + limit].decode("latin-1")

    imports: dict[str, list[str]] = {}
    try:
        if len(dirs) > 1 and dirs[1][0]:
            o = rva2off(dirs[1][0])
            for _ in range(512):
                if o is None or o + 20 > len(data):
                    break
                oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, o)
                if not (oft or name_rva or ft):
                    break
                dll = cstr(rva2off(name_rva)).lower()
                thunk = rva2off(oft or ft)
                funcs: list[str] = []
                step = 8 if pe32plus else 4
                while thunk is not None and thunk + step <= len(data) and len(funcs) < 2000:
                    val = int.from_bytes(data[thunk:thunk + step], "little")
                    if not val:
                        break
                    if val >> (step * 8 - 1):
                        funcs.append(f"#ordinal{val & 0xFFFF}")
                    else:
                        no = rva2off(val & 0x7FFFFFFF)
                        funcs.append(cstr(no + 2 if no is not None else None))
                    thunk += step
                imports[dll] = funcs
                o += 20
    except (struct.error, ValueError):
        pass
    exports: list[str] = []
    try:
        if dirs and dirs[0][0]:
            o = rva2off(dirs[0][0])
            if o and o + 40 <= len(data):
                nnames, names_rva = struct.unpack_from("<II", data, o + 24)[0], struct.unpack_from("<I", data, o + 32)[0]
                no = rva2off(names_rva)
                for i in range(min(nnames, 500)):
                    if no is None:
                        break
                    exports.append(cstr(rva2off(struct.unpack_from("<I", data, no + 4 * i)[0])))
    except (struct.error, ValueError):
        pass
    overlay = 0
    if sections:
        end = max(s["raw_offset"] + s["raw_size"] for s in sections)
        overlay = max(0, len(data) - end)
    return {
        "format": "PE", "kind": "DLL" if chars & 0x2000 else "EXE", "arch": {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "ARM", 0xAA64: "ARM64"}.get(machine, hex(machine)),
        "bits": 64 if pe32plus else 32, "entry_point_rva": hex(entry_rva), "image_base": hex(image_base),
        "entry_section": next((s["name"] for s in sections if s["virtual_address"] <= entry_rva < s["virtual_address"] + max(s["virtual_size"], s["raw_size"])), None),
        "sections": sections, "imports": imports, "exports": exports, "overlay_bytes": overlay,
        "mitigations": {"ASLR": bool(dll_chars & 0x40), "DEP/NX": bool(dll_chars & 0x100), "CFG": bool(dll_chars & 0x4000),
                        "High-entropy ASLR": bool(dll_chars & 0x20), "SafeSEH-exempt (NO_SEH)": bool(dll_chars & 0x400),
                        "Signed (Authenticode dir)": len(dirs) > 4 and dirs[4][0] != 0},
    }


# --------------------------------------------------------------------------- ELF
def parse_elf(data: bytes) -> dict[str, Any]:
    if len(data) < 64:
        raise ValueError("file too small for an ELF image")
    bits = 64 if data[4] == 2 else 32
    en = "<" if data[5] == 1 else ">"
    if bits == 64:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(en + "HHIQQQIHHHHHH", data, 16)
    else:
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = \
            struct.unpack_from(en + "HHIIIIIHHHHHH", data, 16)
    machines = {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 243: "RISC-V"}
    types = {1: "REL", 2: "EXEC", 3: "DYN (PIE / shared object)", 4: "CORE"}
    sections, raw_hdrs = [], []
    for i in range(min(e_shnum, 200)):
        o = e_shoff + i * e_shentsize
        if not e_shoff or o + e_shentsize > len(data):
            break
        if bits == 64:
            name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(en + "IIQQQQIIQQ", data, o)
        else:
            name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(en + "IIIIIIIIII", data, o)
        raw_hdrs.append((name, typ, flags, addr, off, size, link, entsize))
    strtab = b""
    if 0 <= e_shstrndx < len(raw_hdrs):
        _, _, _, _, off, size, _, _ = raw_hdrs[e_shstrndx]
        strtab = data[off:off + size]

    def nm(table: bytes, idx: int) -> str:
        end = table.find(b"\0", idx)
        return table[idx:end if end != -1 else None].decode("latin-1")
    for (name, typ, flags, addr, off, size, link, entsize) in raw_hdrs:
        body = data[off:off + size] if typ != 8 else b""
        sections.append({"name": nm(strtab, name), "type": typ, "address": hex(addr), "raw_offset": off, "raw_size": size, "entropy": entropy(body),
                         "executable": bool(flags & 4), "writable": bool(flags & 1), "readable": True, "alloc": bool(flags & 2)})
    imports, symbols = [], []
    for idx, (name, typ, flags, addr, off, size, link, entsize) in enumerate(raw_hdrs):
        if typ in (11, 2) and 0 <= link < len(raw_hdrs):                     # DYNSYM / SYMTAB
            soff, ssize = raw_hdrs[link][4], raw_hdrs[link][5]
            stab = data[soff:soff + ssize]
            esz = entsize or (24 if bits == 64 else 16)
            for j in range(1, min(size // esz, 20000)):
                o = off + j * esz
                if o + esz > len(data):
                    break
                if bits == 64:
                    st_name, st_info, _, st_shndx = struct.unpack_from(en + "IBBH", data, o)
                else:
                    st_name, _, _, st_info, _, st_shndx = struct.unpack_from(en + "IIIBBH", data, o)
                sym = nm(stab, st_name)
                if sym:
                    (imports if st_shndx == 0 and typ == 11 else symbols).append(sym)
    segs = []
    for i in range(min(e_phnum, 64)):
        o = e_phoff + i * e_phentsize
        if not e_phoff or o + e_phentsize > len(data):
            break
        if bits == 64:
            p_type, p_flags = struct.unpack_from(en + "II", data, o)
        else:
            p_type = struct.unpack_from(en + "I", data, o)[0]
            p_flags = struct.unpack_from(en + "I", data, o + 24)[0]
        segs.append((p_type, p_flags))
    gnu_stack = next((f for t, f in segs if t == 0x6474E551), None)
    names = {s["name"] for s in sections}
    all_syms = set(imports) | set(symbols)
    return {
        "format": "ELF", "kind": types.get(e_type, str(e_type)), "arch": machines.get(e_machine, str(e_machine)), "bits": bits,
        "endian": "little" if en == "<" else "big", "entry_point": hex(e_entry), "sections": sections, "imports": {"(dynamic)": sorted(set(imports))},
        "exports": sorted(set(symbols))[:300], "stripped": ".symtab" not in names,
        "mitigations": {"NX (non-exec stack)": gnu_stack is not None and not (gnu_stack & 1), "PIE": e_type == 3,
                        "RELRO": any(t == 0x6474E552 for t, _ in segs), "Stack canary": "__stack_chk_fail" in all_syms,
                        "FORTIFY_SOURCE": any(s.endswith("_chk") and s != "__stack_chk_fail" for s in all_syms)},
    }


# --------------------------------------------------------------------------- pyc (isolated worker)
PYC_WORKER = r'''
import sys, marshal, dis, json, types
raw = sys.stdin.buffer.read()
hdr = int(sys.argv[1])
out = {"ok": False}
try:
    code = marshal.loads(raw[hdr:])
    assert isinstance(code, types.CodeType)
    names, consts, calls, listing, funcs, imports = set(), [], [], [], [], set()
    def walk(co, depth=0):
        funcs.append({"name": co.co_name, "line": co.co_firstlineno, "argcount": co.co_argcount, "depth": depth})
        names.update(co.co_names)
        prev = None
        for ins in dis.get_instructions(co):
            if len(listing) < 1500:
                listing.append(f"{co.co_name}:{ins.offset:>5} {ins.opname:<22} {ins.argrepr}")
            if ins.opname in ("IMPORT_NAME",):
                imports.add(str(ins.argval))
            if ins.opname in ("LOAD_GLOBAL", "LOAD_NAME", "LOAD_ATTR", "LOAD_METHOD", "LOAD_FROM_DICT_OR_GLOBALS"):
                calls.append({"fn": co.co_name, "name": str(ins.argval), "offset": ins.offset, "line": ins.positions.lineno if getattr(ins, "positions", None) else None})
            prev = ins
        for c in co.co_consts:
            if isinstance(c, types.CodeType):
                walk(c, depth + 1)
            elif isinstance(c, (str, bytes)) and len(c) >= 4 and len(consts) < 3000:
                consts.append(c if isinstance(c, str) else c.decode("latin-1"))
    walk(code)
    out = {"ok": True, "filename": code.co_filename, "name": code.co_name, "functions": funcs[:400], "names": sorted(names)[:2000],
           "constants": consts, "calls": calls[:6000], "imports": sorted(imports), "disassembly": listing, "py_flags": code.co_flags}
except Exception as e:
    out = {"ok": False, "error": type(e).__name__ + ": " + str(e)[:200]}
sys.stdout.write(json.dumps(out))
'''


def analyze_pyc(data: bytes) -> dict[str, Any]:
    magic = struct.unpack("<H", data[:2])[0]
    ver = py_version_from_magic(magic)
    hdr = 16 if magic >= 3394 else 12 if magic >= 3200 else 8
    flags = struct.unpack("<I", data[4:8])[0] if hdr == 16 else 0
    info: dict[str, Any] = {"format": "PYC", "kind": "Python bytecode", "python_version_approx": ver, "magic_number": magic, "header_bytes": hdr,
                            "hash_based_pyc": bool(flags & 1), "sections": [], "imports": {}, "mitigations": {}}
    try:
        proc = subprocess.run([sys.executable, "-I", "-c", PYC_WORKER, str(hdr)], input=data, capture_output=True, timeout=25)
        res = json.loads(proc.stdout.decode("utf-8", "replace") or "{}")
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as exc:
        res = {"ok": False, "error": f"worker failed: {exc}"}
    if not res.get("ok"):
        info["disassembly_available"] = False
        info["disassembly_note"] = (res.get("error") or "unknown error") + (
            f" - this bytecode targets Python {ver}; marshal cannot reliably read other interpreter versions. "
            f"Re-run under Python {ver} for full disassembly. String/constant extraction was still performed." if ver != f"{sys.version_info.major}.{sys.version_info.minor}" else "")
        info.update({"functions": [], "py_calls": [], "constants": [], "disassembly": [], "py_imports": []})
        return info
    info.update({"disassembly_available": True, "source_filename": res["filename"], "module_name": res["name"], "functions": res["functions"],
                 "constants": res["constants"], "disassembly": res["disassembly"], "py_imports": res["imports"], "names": res["names"]})
    py_calls = []
    seen = set()
    for c in res["calls"]:
        key = c["name"]
        base = key.split(".")[-1]
        if base in PY_DANGEROUS and (c["fn"], key) not in seen:
            seen.add((c["fn"], key))
            cwe, sev, why = PY_DANGEROUS[base]
            py_calls.append({"name": key, "function": c["fn"], "offset": c["offset"], "line": c["line"], "cwe": cwe, "severity": sev, "why": why})
    info["py_calls"] = py_calls
    return info


def disassemble_native(data: bytes, info: dict[str, Any], max_instrs: int = 80) -> list[str]:
    """Best-effort x86/x86-64/ARM disassembly of the most interesting executable section, via capstone when
    it is installed. Gives the AI report real disassembled instruction blocks for PE/ELF binaries (previously
    only Python bytecode got real disassembly; native binaries got import/string/entropy metadata only)."""
    try:
        import capstone
    except ImportError:
        return []
    arch = str(info.get("arch", ""))
    bits = info.get("bits", 64)
    if arch in ("x86", "x86-64"):
        cs_arch, cs_mode = capstone.CS_ARCH_X86, (capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)
    elif arch == "ARM64":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
    elif arch == "ARM":
        cs_arch, cs_mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
    else:
        return []
    exec_sections = sorted((s for s in info.get("sections", []) if s.get("executable") and s.get("raw_size")),
                           key=lambda s: -s["raw_size"])
    if not exec_sections:
        return []
    sec = exec_sections[0]
    code = data[sec["raw_offset"]: sec["raw_offset"] + min(sec["raw_size"], 8192)]
    try:
        md = capstone.Cs(cs_arch, cs_mode)
        out = []
        for i, insn in enumerate(md.disasm(code, sec.get("virtual_address", 0))):
            if i >= max_instrs:
                break
            out.append(f"0x{insn.address:08x}: {insn.mnemonic} {insn.op_str}")
        return out
    except Exception:
        return []


# --------------------------------------------------------------------------- findings
def sink_findings(imports: dict[str, list[str]], strings: list[str]) -> list[dict]:
    seen: dict[str, dict] = {}
    for dll, funcs in imports.items():
        for f in funcs:
            base = f.lstrip("_")
            for cand in (f, base, re.sub(r"(?:_chk)$", "", base), re.sub(r"@.*$", "", base)):
                if cand in NATIVE_SINKS and cand not in seen:
                    cwe, sev, why, fix = NATIVE_SINKS[cand]
                    seen[cand] = {"symbol": cand, "library": dll, "cwe": cwe, "severity": sev, "why": why, "fix": fix, "source": "import table"}
    blob_names = set()
    for s in strings:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{2,40}", s):
            blob_names.add(s)
    for name in blob_names:
        if name in NATIVE_SINKS and name not in seen and name not in {"eval", "exec", "compile", "rand", "system", "memcpy", "setuid"}:
            cwe, sev, why, fix = NATIVE_SINKS[name]
            seen[name] = {"symbol": name, "library": "(string table)", "cwe": cwe, "severity": sev, "why": why, "fix": fix, "source": "string reference"}
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    return sorted(seen.values(), key=lambda x: (order[x["severity"]], x["symbol"]))


def indicators(strings: list[str]) -> dict[str, list]:
    urls, ips, secrets, onions = [], [], [], []
    seen: set[str] = set()
    for s in strings:
        for m in URL_RE.finditer(s):
            u = m.group().rstrip(".,;)")
            if u not in seen and not re.search(r"(w3\.org|schemas\.microsoft|xmlsoap|openxmlformats|purl\.org|python\.org|apache\.org/licenses|gnu\.org|verisign|digicert|symantec|microsoft\.com/pki|mozilla\.org)", u):
                seen.add(u)
                host = re.sub(r"^\w+://", "", u).split("/")[0].split(":")[0].lower()
                why = []
                if IP_RE.fullmatch(host):
                    why.append("raw IP host")
                if any(h in u.lower() for h in SUSPICIOUS_HOSTS):
                    why.append("paste/webhook/tunnel/dynamic-DNS service")
                if host.endswith(SUSPICIOUS_TLDS):
                    why.append("high-abuse TLD")
                if u.startswith("http://"):
                    why.append("cleartext HTTP")
                urls.append({"url": u[:200], "c2_suspicion": bool(why and any(w != "cleartext HTTP" for w in why)), "reasons": why})
        for ip in IP_RE.findall(s):
            if not ip.startswith(("0.", "127.", "255.")) and ip not in ips and not re.fullmatch(r"\d\.\d\.\d\.\d", ip):
                ips.append(ip)
        for m in ONION_RE.finditer(s):
            onions.append(m.group())
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(s):
                val = m.group(1) if m.groups() and label == "Hard-coded credential" else m.group()
                if label == "Hard-coded credential" and (val.lower() in ("none", "null", "false", "true", "password", "changeme") or "%" in val or "{" in val):
                    continue
                entry = {"type": label, "preview": mask(val)}
                if entry not in secrets:
                    secrets.append(entry)
    return {"urls": urls[:100], "ips": ips[:60], "onion": sorted(set(onions))[:20], "secrets": secrets[:60]}


def triage(info: dict[str, Any]) -> dict[str, Any]:
    flags: list[dict] = []
    for s in info.get("sections", []):
        low = s["name"].lower()
        if low in PACKER_SECTIONS:
            flags.append({"severity": "HIGH", "title": f"Packer signature: {PACKER_SECTIONS[low]}", "detail": f"section '{s['name']}'"})
        if s["raw_size"] > 2048 and s["entropy"] >= HIGH_ENTROPY and (s.get("executable") or low in (".text", "code", ".data", ".rsrc") or s["name"] == ""):
            flags.append({"severity": "HIGH" if s.get("executable") else "MEDIUM", "title": "High-entropy section (packed / encrypted)",
                          "detail": f"'{s['name']}' entropy {s['entropy']} >= {HIGH_ENTROPY}"})
        if s.get("executable") and s.get("writable"):
            flags.append({"severity": "HIGH", "title": "Writable + executable section (self-modifying / unpacker)", "detail": f"'{s['name']}'"})
    if info["format"] == "PE":
        n_imp = sum(len(v) for v in info["imports"].values())
        names = {f.lower() for v in info["imports"].values() for f in v}
        if sections_missing_entry(info):
            flags.append({"severity": "MEDIUM", "title": "Entry point outside the .text/code section", "detail": f"entry section: {info.get('entry_section')}"})
        if 0 < n_imp <= 6 and {"loadlibrarya", "getprocaddress"} & names:
            flags.append({"severity": "HIGH", "title": "Tiny import table with LoadLibrary/GetProcAddress", "detail": "typical of packers resolving APIs at run time"})
        if info["overlay_bytes"] > 4096:
            flags.append({"severity": "LOW", "title": "Appended overlay data", "detail": f"{info['overlay_bytes']} bytes after the last section"})
        m = info["mitigations"]
        for k in ("ASLR", "DEP/NX"):
            if not m[k]:
                flags.append({"severity": "MEDIUM", "title": f"{k} disabled", "detail": "exploit mitigation missing - rebuild with /DYNAMICBASE /NXCOMPAT"})
        if info["bits"] == 64 and not m["High-entropy ASLR"]:
            flags.append({"severity": "LOW", "title": "High-entropy ASLR disabled", "detail": "link with /HIGHENTROPYVA"})
        if not m["CFG"]:
            flags.append({"severity": "LOW", "title": "Control Flow Guard disabled", "detail": "compile with /guard:cf"})
    elif info["format"] == "ELF":
        m = info["mitigations"]
        for k, hint in (("NX (non-exec stack)", "link with -z noexecstack"), ("PIE", "compile with -fPIE -pie"), ("RELRO", "link with -Wl,-z,relro,-z,now"),
                        ("Stack canary", "compile with -fstack-protector-strong")):
            if not m[k] and not (k == "PIE" and "shared" in info["kind"].lower()):
                flags.append({"severity": "MEDIUM" if k in ("NX (non-exec stack)", "Stack canary") else "LOW", "title": f"{k} missing", "detail": hint})
        if info.get("stripped"):
            flags.append({"severity": "LOW", "title": "Stripped symbols", "detail": "no .symtab (normal for release builds; hinders analysis)"})
        if len(info["sections"]) == 0:
            flags.append({"severity": "HIGH", "title": "No section headers", "detail": "section table removed/corrupted - common anti-analysis trick (e.g. UPX-packed ELF)"})
    return {"flags": flags}


def sections_missing_entry(info: dict[str, Any]) -> bool:
    es = (info.get("entry_section") or "").lower()
    return bool(info.get("sections")) and es not in (".text", "text", "code", ".code", "")


def risk_score(info: dict, sinks: list[dict], ind: dict, flags: list[dict]) -> dict[str, Any]:
    pts = 0.0
    for f in flags:
        pts += SEV_W.get(f["severity"], 0) * (1.3 if "ack" in f["title"] or "entropy" in f["title"] else 1)
    pts += min(20.0, sum(SEV_W[s["severity"]] * 0.7 for s in sinks))      # imports alone (system, strcpy...) are normal in benign software
    for c in info.get("py_calls", []):
        pts += SEV_W[c["severity"]] * 0.8
    pts += 12 * sum(1 for u in ind["urls"] if u["c2_suspicion"]) + 14 * len(ind["secrets"]) + 8 * len(ind["onion"])
    score = int(round(100 * (1 - math.exp(-pts / 50.0))))
    verdict = "HIGH RISK" if score >= 70 else "SUSPICIOUS" if score >= 40 else "LOW RISK" if score >= 15 else "CLEAN (no strong indicators)"
    return {"score": score, "verdict": verdict, "raw_points": round(pts, 1)}


# --------------------------------------------------------------------------- AI report
AI_SYSTEM = (
    "You are a senior malware reverse engineer and secure-coding mentor. You are given STATIC triage data of a binary or Python bytecode "
    "(never run). Reply with ONE JSON object with keys: summary (string), behavior_assessment (string: what the sample most likely does, "
    "with explicit confidence and which evidence supports it), decompiled_source (string: for Python bytecode reconstruct plausible Python source "
    "from the disassembly; for native files give C-like pseudocode of the likely logic derived ONLY from imports/strings and say it is a sketch), "
    "remediation (array of short imperative strings for defenders AND for developers), iocs (array of strings), confidence (low|medium|high). "
    "Never invent indicators that are not in the data. State uncertainty plainly."
) + EXTENDED_SCHEMA_INSTRUCTIONS + BILINGUAL_INSTRUCTIONS


def offline_report(rep: dict[str, Any]) -> dict[str, Any]:
    r, info = rep["risk"], rep["info"]
    ev = []
    if rep["triage"]["flags"]:
        ev.append("triage flags: " + "; ".join(f["title"] for f in rep["triage"]["flags"][:5]))
    if rep["sinks"]:
        ev.append("dangerous APIs: " + ", ".join(s["symbol"] for s in rep["sinks"][:8]))
    c2 = [u["url"] for u in rep["indicators"]["urls"] if u["c2_suspicion"]]
    if c2:
        ev.append("suspicious network endpoints: " + ", ".join(c2[:3]))
    if rep["indicators"]["secrets"]:
        ev.append(f"{len(rep['indicators']['secrets'])} hard-coded secret(s)")
    rem = []
    if any(f["title"].startswith(("Packer", "High-entropy")) for f in rep["triage"]["flags"]):
        rem.append("Detonate only in an isolated sandbox; unpack (e.g. `upx -d` for UPX) before deeper analysis.")
    if c2:
        rem.append("Block the listed hosts/IPs at DNS and egress firewall and hunt for them in proxy logs.")
    if rep["indicators"]["secrets"]:
        rem.append("Rotate every credential/key found in the binary immediately and move secrets to a vault or environment injection.")
    seen = set()
    for s in rep["sinks"][:8]:
        if s["fix"] not in seen:
            seen.add(s["fix"]); rem.append(f"{s['symbol']}: {s['fix']}")
    for f in rep["triage"]["flags"]:
        if "disabled" in f["title"] or "missing" in f["title"]:
            rem.append(f"{f['title']}: {f['detail']}")
    if info["format"] == "PYC" and info.get("py_calls"):
        rem.append("Treat exec/eval/marshal loaders as obfuscation: obtain the original source or run the module only in a sandbox.")
    if not rem:
        rem.append("No actionable weaknesses found by static triage; keep the build pipeline's hardening flags enabled.")
    decomp = "\n".join(info.get("disassembly", [])[:60]) if info["format"] == "PYC" and info.get("disassembly_available") else \
        "(offline mode: no LLM key, so no source reconstruction. Static evidence is listed above; add a Gemini/Groq key for AI decompilation.)"
    kev = rep.get("kev_matches") or []
    if kev:
        rem.append(f"{len(kev)} related CVE(s) are in the CISA Known Exploited Vulnerabilities catalog (actively exploited in the wild) - "
                  "treat anything matching this binary's stack/imports as top priority: " + ", ".join(m["cve_id"] for m in kev[:5]))
    texts = [f["title"] for f in rep["triage"]["flags"]] + [s["symbol"] for s in rep["sinks"][:8]] + [info["format"]]
    dashboard = default_extended({}, texts, len(kev))
    dashboard["risk_score"] = r["score"]          # the binary scanner already computes a calibrated 0-100 risk score
    return {"summary": f"{info['format']} {info.get('kind', '')} ({info.get('arch', info.get('python_version_approx', ''))}) - risk {r['score']}/100, {r['verdict']}.",
            "behavior_assessment": ("Evidence: " + " | ".join(ev)) if ev else "No strong malicious or vulnerable indicators were found by static analysis.",
            "decompiled_source": decomp, "remediation": rem, "iocs": [u["url"] for u in rep["indicators"]["urls"]][:20] + rep["indicators"]["ips"][:10],
            "confidence": "medium" if ev else "low", "dashboard": dashboard}


def _ai_prompt(rep: dict[str, Any]) -> str:
    info = rep["info"]
    slim = {"file": rep["file"], "format": info["format"], "kind": info.get("kind"), "arch": info.get("arch"), "risk": rep["risk"],
            "triage_flags": rep["triage"]["flags"][:20], "dangerous_sinks": rep["sinks"][:30], "indicators": rep["indicators"],
            "sections": [{k: s[k] for k in ("name", "entropy", "executable", "writable")} for s in info.get("sections", [])][:30],
            "imports": {k: v[:60] for k, v in list(info.get("imports", {}).items())[:25]}, "mitigations": info.get("mitigations"),
            "python_dangerous_calls": info.get("py_calls", [])[:40], "python_functions": [f["name"] for f in info.get("functions", [])][:80]}
    txt = json.dumps(slim, default=str)[:24000]
    if info["format"] == "PYC" and info.get("disassembly_available"):
        txt += "\n\nBYTECODE DISASSEMBLY (truncated):\n" + "\n".join(info["disassembly"][:600]) + \
               "\n\nSTRING CONSTANTS:\n" + "\n".join(c[:120] for c in info.get("constants", [])[:150])
    elif info["format"] in ("PE", "ELF") and info.get("disassembly_available"):
        txt += (f"\n\nDISASSEMBLED INSTRUCTION BLOCK (capstone, {info.get('arch')}, most interesting executable "
                "section, truncated):\n" + "\n".join(info["disassembly"]))
    txt += kev_prompt_block(rep.get("kev_matches") or [])
    return txt


# --------------------------------------------------------------------------- facade
class BinaryREAScanner:
    """analyze(data, filename) -> report dict.  `engine` is an optional HealerEngine used for the AI report."""

    def __init__(self, engine: Any = None):
        self.engine = engine

    def analyze(self, data: bytes, filename: str = "sample.bin", ai: bool = True, provider: str = "auto") -> dict[str, Any]:
        if not data:
            raise ValueError("empty file")
        if len(data) > MAX_BYTES:
            raise ValueError(f"file larger than {MAX_BYTES // 1024 // 1024} MB limit")
        fmt = detect_format(data, filename)
        if fmt == "UNKNOWN":
            ext = Path(filename).suffix.lower()
            raise ValueError(f"unsupported or corrupted file (extension {ext or 'none'}); supported: .exe .dll .so .elf .pyc")
        try:
            info = parse_pe(data) if fmt == "PE" else parse_elf(data) if fmt == "ELF" else analyze_pyc(data)
        except (struct.error, ValueError, IndexError) as exc:
            raise ValueError(f"malformed {fmt} file: {exc}") from exc
        if fmt in ("PE", "ELF"):
            info["disassembly"] = disassemble_native(data, info)
            info["disassembly_available"] = bool(info["disassembly"])
        strings = extract_strings(data)
        if fmt == "PYC":
            # with a working disassembly the code-object constants are exact; raw marshal bytes only add merged noise
            strings = list(info["constants"]) if info.get("disassembly_available") else strings
        sinks = sink_findings(info.get("imports", {}), strings)
        if fmt == "PYC":
            for c in info.get("py_calls", []):
                if c["name"].split(".")[-1] in ("eval", "exec", "system", "popen", "Popen", "loads", "b64decode", "__import__", "compile", "CDLL", "decompress"):
                    sinks.append({"symbol": c["name"], "library": "python bytecode", "cwe": c["cwe"], "severity": c["severity"], "why": c["why"],
                                  "fix": "Remove dynamic execution / validate and sandbox inputs.", "source": f"function {c['function']}"})
        ind = indicators(strings)
        tri = triage(info)
        if fmt == "PYC":
            names = {c["name"].split(".")[-1] for c in info.get("py_calls", [])}
            if {"exec", "eval"} & names and {"loads", "b64decode", "decompress"} & names:
                tri["flags"].append({"severity": "HIGH", "title": "Obfuscated loader: exec/eval of decoded payload",
                                     "detail": "exec/eval combined with marshal/base64/zlib - classic packed-Python malware stub"})
            if info.get("disassembly_available") is False:
                tri["flags"].append({"severity": "LOW", "title": "Bytecode could not be disassembled", "detail": info["disassembly_note"][:200]})
        for key in ("constants", "disassembly"):         # raw secrets never leave the scanner (UI, JSON export, LLM prompt)
            if isinstance(info.get(key), list):
                info[key] = [redact(x) for x in info[key]]
        strings = [redact(x) for x in strings]
        rep: dict[str, Any] = {"file": filename, "size": len(data), "hashes": hashes(data), "entropy_overall": entropy(data), "info": info,
                               "triage": tri, "sinks": sinks, "indicators": ind, "strings_sample": [s for s in strings if len(s) >= 8][:60],
                               "safety": "Static analysis only - the sample was never executed."}
        rep["risk"] = risk_score(info, sinks, ind, tri["flags"])
        kev_terms = [info["format"], str(info.get("kind", "")), str(info.get("arch", ""))] + [s["symbol"] for s in sinks[:6]] + \
            [f["title"] for f in tri["flags"][:4]] + list(info.get("imports", {}))[:4]
        rep["kev_matches"] = kev_matches_for(kev_terms, limit=8)
        rep["ai_report"], rep["ai_meta"] = self._report(rep, ai, provider)
        return rep

    def _report(self, rep: dict[str, Any], ai: bool, provider: str) -> tuple[dict, dict]:
        base = offline_report(rep)
        if ai and self.engine is not None and provider != "offline":
            try:
                data, meta = self.engine.complete_json(AI_SYSTEM, _ai_prompt(rep), provider)
            except Exception as exc:     # an LLM problem must never break the scan
                data, meta = None, {"provider": "offline", "model": "template", "error": str(exc)[:160]}
            if data:
                merged = {**base}
                for k in ("summary", "behavior_assessment", "decompiled_source", "confidence"):
                    if isinstance(data.get(k), str) and data[k].strip():
                        merged[k] = data[k]
                for k in ("remediation", "iocs"):
                    if isinstance(data.get(k), list) and data[k]:
                        merged[k] = [str(x) for x in data[k]][:40]
                merged["dashboard"] = parse_extended(data.get("dashboard"), base["dashboard"])
                merged["dashboard"]["risk_score"] = rep["risk"]["score"]   # keep the scanner's own calibrated score authoritative
                merged.update(extract_ar_fields(data))
                return merged, meta
            return base, meta
        return base, {"provider": "offline", "model": "template", "attempts": []}


def analyze_file(path: str | Path, ai: bool = True, engine: Any = None) -> dict[str, Any]:
    p = Path(path)
    return BinaryREAScanner(engine).analyze(p.read_bytes(), p.name, ai=ai)
