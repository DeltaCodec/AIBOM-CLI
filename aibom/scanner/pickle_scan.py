"""
Static pickle scanning: lists the globals a pickle would import, without executing it.

A pickle can only run code through the globals it imports, so each one is classified:
known-dangerous → "unsafe", known-harmless → "safe", anything else → "unverified".
"""
from __future__ import annotations

import io
import pickletools
import re
import zipfile
from pathlib import Path
from typing import Optional

PICKLE_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".joblib"}

_MAX_PICKLE_BYTES = 64 * 1024 * 1024   # cap reads at 64 MB — guards against zip bombs

# Legacy (non-zip) torch.save writes five pickles in a row, then raw tensor data.
_LEGACY_TORCH_MAGIC = (0x1950A86A20F9469CFC6C).to_bytes(10, "little")
_LEGACY_TORCH_PICKLES = 5

_DANGEROUS_MODULES = {
    "os", "posix", "nt", "posixpath", "ntpath", "subprocess", "sys", "shutil", "socket",
    "importlib", "runpy", "pty", "commands", "webbrowser", "ctypes", "_ctypes", "pickle",
    "_pickle", "cloudpickle", "dill", "code", "codeop", "bdb", "pdb", "asyncio",
    "multiprocessing", "timeit", "cProfile", "profile", "trace", "pip",
    "ensurepip", "venv", "http", "urllib", "requests", "ftplib", "smtplib", "telnetlib",
    "platform", "pydoc", "pkgutil", "zipimport", "marshal", "types",
    "operator", "_operator", "io", "_io", "linecache", "site",
}
_DANGEROUS_PREFIXES = ("torch.hub", "torch.serialization.load", "torch.load", "torch.jit",
                       "torch.package", "torch.utils.cpp_extension", "torch.utils.model_zoo",
                       "torch.distributed", "torch.multiprocessing", "numpy.testing",
                       "numpy.f2py", "numpy.distutils")

_SAFE_BUILTINS = {
    "set", "frozenset", "dict", "list", "tuple", "int", "float", "complex", "bool", "str",
    "bytes", "bytearray", "slice", "range", "object", "long", "unicode", "xrange",
}
_SAFE_GLOBALS = {
    "collections.OrderedDict", "collections.defaultdict", "collections.Counter",
    "collections.deque", "copyreg._reconstructor", "copy_reg._reconstructor",
    "_codecs.encode", "_io.BytesIO", "io.BytesIO", "argparse.Namespace", "pathlib.PosixPath", "pathlib.WindowsPath",
    "pathlib.PurePosixPath", "datetime.datetime", "datetime.date", "datetime.timedelta",
    "torch.Size", "torch.device", "torch.Tensor", "torch.dtype", "torch.Generator",
    "torch._tensor._rebuild_from_type_v2", "torch.serialization._get_layout",
    "torch.storage.UntypedStorage",
    "torch.storage.TypedStorage", "torch.nn.parameter.Parameter",
    "numpy.dtype", "numpy.ndarray", "numpy.core.multiarray._reconstruct",
    "numpy._core.multiarray._reconstruct", "numpy.core.multiarray.scalar",
    "numpy._core.multiarray.scalar", "numpy.core.numeric._frombuffer",
    "numpy._core.numeric._frombuffer",
}
_SAFE_PATTERNS = re.compile(
    r"torch\.(cuda\.)?[A-Z][A-Za-z0-9]*Storage"
    r"|torch\.(bool|half|double|(b|bf|u?int|float|complex)\d+)"
    r"|torch\._utils\._rebuild_\w+"
    r"|torch\.nn\.modules\.[a-z_]+\.[A-Z]\w*"
)

_SEVERITY = ("safe", "unverified", "skipped", "unsafe")
_STRING_OPS = {
    "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE",
    "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8",
}


def worst_status(a: Optional[str], b: Optional[str]) -> Optional[str]:
    known = [s for s in (a, b) if s is not None]
    return max(known, key=_SEVERITY.index) if known else None


def scan_pickle(path: Path) -> tuple[Optional[str], list[str]]:
    """Return (status, findings) for a file.

    status: "safe", "unsafe", "unverified" (imports globals we do not know),
    "skipped" (could not be read or parsed), or None when the file is not a pickle.
    """
    try:
        if zipfile.is_zipfile(path):
            return _scan_zip(path)
        with path.open("rb") as fh:
            raw = fh.read(_MAX_PICKLE_BYTES)
    except Exception:
        return "skipped", []

    status, findings = scan_bytes(raw)
    # .bin is also used for formats that are not pickles (GGML, ONNX external data)
    if path.suffix.lower() == ".bin" and status == "skipped" and raw[:1] != b"\x80":
        return None, []
    return status, findings


def _scan_zip(path: Path) -> tuple[str, list[str]]:
    """PyTorch saves are ZIP archives containing <name>/data.pkl."""
    status: Optional[str] = None
    findings: list[str] = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if not info.filename.lower().endswith((".pkl", ".pickle")):
                continue
            if info.file_size > _MAX_PICKLE_BYTES:
                member_status, member_findings = "skipped", []
            else:
                member_status, member_findings = scan_bytes(zf.read(info))
            status = worst_status(status, member_status)
            findings.extend(f for f in member_findings if f not in findings)
    return status or "skipped", findings


def scan_bytes(raw: bytes) -> tuple[str, list[str]]:
    stream = io.BytesIO(raw)
    required = _LEGACY_TORCH_PICKLES if _LEGACY_TORCH_MAGIC in raw[:32] else 1
    found: list[str] = []
    complete = 0
    while stream.tell() < len(raw):
        names, ok = _pickle_globals(stream)
        if not ok:
            # A truncated pickle still runs up to the point where it breaks. Once the
            # required pickles are read, though, the rest is usually raw tensor data.
            if complete >= required:
                names = [n for n in names if _classify(n) == "unsafe"]
            found.extend(names)
            break
        found.extend(names)
        complete += 1

    found = list(dict.fromkeys(found))
    unsafe = [n for n in found if _classify(n) == "unsafe"]
    if unsafe:
        return "unsafe", unsafe
    if complete < required:
        return "skipped", []
    unknown = [n for n in found if _classify(n) == "unverified"]
    return ("unverified", unknown) if unknown else ("safe", [])


def _classify(name: str) -> str:
    module, _, attr = name.rpartition(".")
    if module in ("builtins", "__builtin__"):
        return "safe" if attr in _SAFE_BUILTINS else "unsafe"
    if name in _SAFE_GLOBALS or _SAFE_PATTERNS.fullmatch(name):
        return "safe"
    if name.split(".")[0] in _DANGEROUS_MODULES or name.startswith(("builtins.", "__builtin__.")):
        return "unsafe"
    if any(name == p or name.startswith(p + ".") for p in _DANGEROUS_PREFIXES):
        return "unsafe"
    return "unverified"


def _pickle_globals(stream: io.BytesIO) -> tuple[list[str], bool]:
    """Read one pickle and return (imported globals, whether it was complete)."""
    names: list[str] = []
    # Values pushed so far; only strings matter, everything else is None.
    pushed: list[Optional[str]] = []
    memo: dict[int, Optional[str]] = {}
    try:
        for op, arg, _pos in pickletools.genops(stream):
            if op.name in ("GLOBAL", "INST"):
                names.append(arg.replace(" ", ".", 1))
                pushed.append(None)
            elif op.name == "STACK_GLOBAL":
                module, attr = (pushed[-2:] if len(pushed) >= 2 else (None, None))
                if module is None or attr is None:
                    names.append("<computed name>")
                else:
                    names.append(f"{module}.{attr}")
                pushed.append(None)
            elif op.name in ("EXT1", "EXT2", "EXT4"):
                names.append("<copyreg extension>")
                pushed.append(None)
            elif op.name in _STRING_OPS:
                pushed.append(arg if isinstance(arg, str) else None)
            elif op.name == "MEMOIZE":
                memo[len(memo)] = pushed[-1] if pushed else None
            elif op.name in ("PUT", "BINPUT", "LONG_BINPUT"):
                memo[arg] = pushed[-1] if pushed else None
            elif op.name in ("GET", "BINGET", "LONG_BINGET"):
                pushed.append(memo.get(arg))
            elif op.name in ("PROTO", "FRAME", "STOP"):
                pass
            else:
                # Any other opcode puts something else on top of the stack.
                pushed.append(None)
    except Exception:
        return names, False
    return names, True
