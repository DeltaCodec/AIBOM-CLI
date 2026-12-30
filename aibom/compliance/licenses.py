from __future__ import annotations

import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Optional
from urllib.parse import quote

import requests
from packaging.utils import canonicalize_name

_PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"
_CLASSIFIER_PREFIX = "License :: OSI Approved :: "

DEFAULT_ALLOWLIST = {
    "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Python-2.0", "PSF-2.0", "MPL-2.0", "LGPL-2.1",
    "Unlicense", "CC0-1.0", "0BSD", "MIT-0", "BlueOak-1.0.0", "HPND", "Zlib",
}

SPDX_ALIASES = {
    "Apache 2.0": "Apache-2.0",
    "Apache2": "Apache-2.0",
    "Apache License 2.0": "Apache-2.0",
    "Apache Software License": "Apache-2.0",
    "MIT License": "MIT",
    "Expat": "MIT",
    "Expat License": "MIT",
    "PSFL": "PSF-2.0",
    "The Unlicense (Unlicense)": "Unlicense",
    "The Unlicense": "Unlicense",
    "BSD": "BSD-3-Clause",
    "BSD License": "BSD-3-Clause",
    "BSD-2": "BSD-2-Clause",
    "BSD-3": "BSD-3-Clause",
    "BSD 2-Clause": "BSD-2-Clause",
    "BSD 3-Clause": "BSD-3-Clause",
    "GNU Lesser General Public License v2 (LGPLv2)": "LGPL-2.1",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.1",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "ISC License (ISCL)": "ISC",
    "ISC License": "ISC",
    "Public Domain": "Unlicense",
    "Python Software Foundation License": "PSF-2.0",
    "Historical Permission Notice and Disclaimer (HPND)": "HPND",
}

COPYLEFT = {"GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0", "MPL-2.0"}


# "SEE LICENSE IN LICENSE.md", "Dual License": the terms are somewhere else
_SAYS_NOTHING = re.compile(r"(?i)see license\b|dual[- ]licen[sc]ed?$|(?:other|custom|license)$")


@dataclass
class LicenseResult:
    package: str
    version: str
    license: Optional[str]
    spdx_id: Optional[str]
    allowed: bool
    copyleft: bool
    source: str = "unknown"   # "pypi" | "local" | "unknown"


def check_licenses(
    packages: list,
    allowlist: set[str] | None = None,
    use_pypi: bool = True,
    max_workers: int = 16,
) -> list[LicenseResult]:
    if allowlist is None:
        allowlist = DEFAULT_ALLOWLIST

    pypi_map: dict[str, tuple[str, str]] = {}  # name -> (raw_license, source)
    if use_pypi:
        pypi_map = _fetch_pypi_licenses(packages, max_workers)

    local_map = _local_licenses()

    results = []
    for dep in packages:
        key = dep.name.lower()
        stated = getattr(dep, "license", None)      # npm lock files include it

        if stated:
            raw, source = stated, "lock file"
        elif pypi_map.get(key, ("UNKNOWN", ""))[0] != "UNKNOWN":
            raw, source = pypi_map[key]
        else:
            raw_local = local_map.get(canonicalize_name(dep.name))
            raw = raw_local or "UNKNOWN"
            source = "local" if raw_local else "unknown"

        if raw and _SAYS_NOTHING.match(raw):
            raw = "UNKNOWN"
        spdx = _normalize(raw) if raw and raw != "UNKNOWN" else None
        allowed = bool(spdx) and (raw in allowlist or _is_allowed(spdx, allowlist))
        copyleft = bool(spdx) and any(_base_id(i) in COPYLEFT for i in _license_ids(spdx))

        results.append(LicenseResult(
            package=dep.name,
            version=dep.version,
            license=raw,
            spdx_id=spdx,
            allowed=allowed,
            copyleft=copyleft,
            source=source,
        ))

    return results


def _fetch_pypi_licenses(
    packages: list,
    max_workers: int,
) -> dict[str, tuple[str, str]]:
    """Query PyPI JSON API concurrently. Returns {name_lower: (raw_license, "pypi")}."""
    results: dict[str, tuple[str, str]] = {}

    def fetch(name: str, version: str) -> tuple[str, Optional[str]]:
        try:
            if name.startswith("npm:"):
                package = quote(name.removeprefix("npm:"), safe="@")
                tag = "latest" if version == "unknown" else quote(version, safe="")
                resp = requests.get(f"https://registry.npmjs.org/{package}/{tag}", timeout=10)
                resp.raise_for_status()
                lic = resp.json().get("license")
                lic = lic.get("type") if isinstance(lic, dict) else lic
                return name.lower(), lic if isinstance(lic, str) else "UNKNOWN"
            safe_name = quote(name, safe="")
            safe_version = quote(version, safe="")
            if version == "unknown":
                url = f"https://pypi.org/pypi/{safe_name}/json"
            else:
                url = _PYPI_URL.format(name=safe_name, version=safe_version)
            resp = requests.get(url, timeout=10)
            if resp.status_code == 404:
                # version not on PyPI (editable/local) — try without version
                resp = requests.get(
                    f"https://pypi.org/pypi/{safe_name}/json", timeout=10
                )
            resp.raise_for_status()
            info = resp.json().get("info", {})
            lic_field = info.get("license") or ""
            raw = (
                info.get("license_expression")                          # PEP 639 SPDX — most precise
                or (lic_field if len(lic_field) <= 64 else None)        # skip full license texts
                or _license_from_classifiers(info.get("classifiers") or [])
            )
            return name.lower(), raw or "UNKNOWN"
        except Exception:
            return name.lower(), None

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(fetch, dep.name, dep.version): dep.name
            for dep in packages
            if dep.version != "editable" and not getattr(dep, "license", None)
        }
        for future in as_completed(futures):
            key, raw = future.result()
            if raw:
                results[key] = (raw, "pypi")

    return results


def _local_licenses() -> dict[str, str]:
    """pip-licenses → importlib.metadata fallback. Keys are canonical package names."""
    try:
        import json as _json
        result = subprocess.run(
            [sys.executable, "-m", "piplicenses", "--format", "json", "--with-system"],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode == 0 and result.stdout.strip():
            data = _json.loads(result.stdout)
            return {canonicalize_name(e["Name"]): e.get("License", "UNKNOWN") for e in data}
    except Exception:
        pass
    return _importlib_licenses()


def _importlib_licenses() -> dict[str, str]:
    from importlib.metadata import distributions

    result: dict[str, str] = {}
    for dist in distributions():
        try:
            meta = dist.metadata
            lic = meta.get("License-Expression")
            if not lic:
                field = meta.get("License") or ""
                lic = field if len(field) <= 64 else None      # skip full license texts
            if not lic or lic == "UNKNOWN":
                lic = _license_from_classifiers(meta.get_all("Classifier") or [])
            result.setdefault(canonicalize_name(meta["Name"]), lic or "UNKNOWN")
        except Exception:
            continue
    return result


def _license_from_classifiers(classifiers: list[str]) -> Optional[str]:
    for c in classifiers:
        if c.startswith(_CLASSIFIER_PREFIX):
            return c[len(_CLASSIFIER_PREFIX):]
    return None


# ── license expressions ───────────────────────────────────────────────────────

_KNOWN_IDS = {i.lower(): i for i in DEFAULT_ALLOWLIST | COPYLEFT | set(SPDX_ALIASES.values())}
_ALIASES_LOWER = {k.lower(): v for k, v in SPDX_ALIASES.items()}

# Families searched for in free-form names such as "Apache License, Version 2.0".
_FAMILY_PATTERNS = {
    "gpl": r"\b[al]?gpl|general public|gnu\b",
    "apache": r"\bapache\b",
    "mit": r"\bmit\b",
    "bsd": r"\bbsd\b",
    "mpl": r"\bmpl|mozilla",
    "isc": r"\bisc\b",
    "psf": r"\bpsf\b|python software foundation",
    "proprietary": r"proprietary|commercial|all rights reserved",
}


def _normalize(license_str: str) -> Optional[str]:
    """Return an SPDX id or expression, or the original text when it is not recognised."""
    stripped = (license_str or "").strip()
    if not stripped:
        return None
    if stripped.lower() in _ALIASES_LOWER:
        return _ALIASES_LOWER[stripped.lower()]
    tokens = _tokenize(stripped)
    if tokens:
        return " ".join(
            t if t in _OPERATORS else _normalize_leaf(t) for t in tokens
        ).replace("( ", "(").replace(" )", ")")
    return _normalize_leaf(stripped)


def _normalize_leaf(name: str) -> str:
    low = name.lower()
    if low in _ALIASES_LOWER:
        return _ALIASES_LOWER[low]
    if low in _KNOWN_IDS:
        return _KNOWN_IDS[low]
    if re.fullmatch(r"[A-Za-z]+-\d[\w.]*(-only|-or-later|\+)?", name):
        return name     # already shaped like an SPDX id
    families = [f for f, pat in _FAMILY_PATTERNS.items() if re.search(pat, low)]
    if len(families) != 1:
        return name     # unknown, or several licenses in one string: do not guess
    family = families[0]
    if family == "apache" and "1." not in low:
        return "Apache-2.0"
    if family == "mit":
        return "MIT"
    if family == "bsd" and not re.search(r"\b[014]\b|zero|four|original", low):
        return "BSD-2-Clause" if re.search(r"\b2\b|two|simplified", low) else "BSD-3-Clause"
    if family == "mpl" and "2" in low:
        return "MPL-2.0"
    if family == "isc":
        return "ISC"
    if family == "psf":
        return "PSF-2.0"
    return name


_OPERATORS = {"AND", "OR", "WITH", "(", ")"}


def _tokenize(text: str) -> Optional[list[str]]:
    """Split an SPDX expression into tokens; None when *text* is not an expression.

    Operands keep their spaces, so "MIT License AND Apache 2.0" works too.
    """
    parts = [p.strip() for p in re.split(r"(\(|\)|\b(?:AND|OR|WITH)\b)", text)]
    tokens = [p for p in parts if p]
    if not {"AND", "OR", "WITH"} & set(tokens):
        return None
    try:
        _evaluate(tokens, lambda _id: True)
    except ValueError:
        return None
    return tokens


def _evaluate(tokens: list[str], ok) -> bool:
    """Evaluate an expression: AND needs both sides, OR needs one, WITH keeps the base license."""
    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("unexpected end of license expression")
        pos += 1
        return tokens[pos - 1]

    def atom() -> bool:
        tok = take()
        if tok == "(":
            value = either()
            if take() != ")":
                raise ValueError("unbalanced parenthesis")
            return value
        if tok in _OPERATORS:
            raise ValueError(f"unexpected {tok}")
        if peek() == "WITH":
            take()
            if take() in _OPERATORS:
                raise ValueError("missing exception id")
        return ok(tok)

    def both() -> bool:
        value = atom()
        while peek() == "AND":
            take()
            right = atom()
            value = value and right
        return value

    def either() -> bool:
        value = both()
        while peek() == "OR":
            take()
            right = both()
            value = value or right
        return value

    result = either()
    if pos != len(tokens):
        raise ValueError("trailing tokens")
    return result


def _base_id(spdx_id: str) -> str:
    return re.sub(r"(-only|-or-later|\+)$", "", spdx_id)


def _license_ids(spdx: str) -> list[str]:
    return [t for t in (_tokenize(spdx) or [spdx]) if t not in _OPERATORS]


def _is_allowed(spdx: str, allowlist: set[str]) -> bool:
    def ok(i: str) -> bool:
        return i in allowlist or _base_id(i) in allowlist

    tokens = _tokenize(spdx)
    return _evaluate(tokens, ok) if tokens else ok(spdx)
