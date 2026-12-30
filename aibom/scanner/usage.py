"""Which packages the project's own code imports, tests and samples aside."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .deps import _DEV_FILE, _SKIP_DIRS, NPM, Dependency

_JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue"}
_JS_IMPORT = re.compile(r"""(?:\bfrom|\bimport|\brequire\(|\bimport\()\s*['"]([^'"\s]+)['"]""")
_PY_IMPORT = re.compile(r"(?m)^\s*(?:from|import)\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*)")
_TEST_NAME = re.compile(r"(?:^|/)(?:test_[^/]*|conftest\.py)$|[._-](?:test|spec|stories)\.\w+$|(?:^|/)__tests__/")
_MAX_BYTES = 2 * 1024 * 1024

# Packages imported under another name
_IMPORT_NAMES = {
    "pillow": "pil", "pyyaml": "yaml", "scikit-learn": "sklearn", "scikit-image": "skimage",
    "opencv-python": "cv2", "opencv-python-headless": "cv2", "beautifulsoup4": "bs4",
    "python-dotenv": "dotenv", "pyjwt": "jwt", "python-jose": "jose", "protobuf": "google.protobuf",
    "psycopg2-binary": "psycopg2", "pymupdf": "fitz", "faiss-cpu": "faiss", "faiss-gpu": "faiss",
    "python-docx": "docx", "python-pptx": "pptx", "pycryptodome": "crypto", "gitpython": "git",
    "python-dateutil": "dateutil", "attrs": "attr", "pdfminer-six": "pdfminer", "django-rest-framework":
    "rest_framework", "djangorestframework": "rest_framework", "google-generativeai": "google.generativeai",
    "google-genai": "google.genai", "pyzmq": "zmq", "mysqlclient": "mysqldb", "websocket-client": "websocket",
    "discord-py": "discord", "umap-learn": "umap", "msgpack-python": "msgpack", "langchain-core": "langchain_core",
}


def mark_imported(project_path: str, deps: list[Dependency]) -> None:
    """Set dep.imported on every package whose import is seen in the code."""
    python, js = _imports(Path(project_path))
    for dep in deps:
        if dep.name.startswith(NPM):
            dep.imported = dep.package in js
        else:
            name = re.sub(r"[-_.]+", "-", dep.package).lower()
            module = _IMPORT_NAMES.get(name, name.replace("-", "_"))
            dep.imported = module in python or name.replace("-", ".") in python


def _imports(root: Path) -> tuple[set[str], set[str]]:
    python: set[str] = set()
    js: set[str] = set()
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in files:
            path = Path(folder) / name
            where = path.relative_to(root).as_posix()
            if path.suffix not in {".py", ".ipynb"} | _JS_SUFFIXES or _DEV_FILE.search(where) \
                    or _TEST_NAME.search(where):
                continue
            try:
                if path.is_symlink() or path.stat().st_size > _MAX_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if path.suffix in _JS_SUFFIXES:
                for spec in _JS_IMPORT.findall(text):
                    parts = spec.split("/")
                    js.add("/".join(parts[:2]) if spec.startswith("@") else parts[0])
                continue
            if path.suffix == ".ipynb":
                text = _notebook(text)
            for names in _PY_IMPORT.findall(text):
                for module in re.split(r"\s*,\s*", names):
                    parts = module.lower().split(".")
                    python.update(".".join(parts[:n]) for n in range(1, len(parts) + 1))
    return python, js


def _notebook(text: str) -> str:
    try:
        cells = json.loads(text).get("cells", [])
        return "\n".join("".join(c.get("source", [])) for c in cells if c.get("cell_type") == "code")
    except (ValueError, AttributeError, TypeError):
        return ""
