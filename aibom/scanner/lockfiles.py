"""Readers for lock files and JavaScript manifests: (package, version) pairs, as written."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

Locked = dict[tuple[str, str], str]       # (name, version) → license, "" when not stated

PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock")
UNSUPPORTED_LOCKS = ("bun.lock", "bun.lockb")
_EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")


def read_lock(path: Path) -> Locked:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if path.name == "Pipfile.lock":
        data = json.loads(text)
        return {(name, str(info["version"]).lstrip("=")): ""
                for group in ("default", "develop") for name, info in (data.get(group) or {}).items()
                if isinstance(info, dict) and info.get("version")}
    if path.name in PYTHON_LOCKS:
        return {(p["name"], str(p["version"])): "" for p in tomllib.loads(text).get("package", [])
                if p.get("version") and not _is_local(p.get("source"))}
    if path.name == "pnpm-lock.yaml":
        return _pnpm(text)
    if path.name == "yarn.lock":
        return _yarn(text)
    return _npm(json.loads(text))


def _is_local(source: object) -> bool:
    """The project's own packages appear in its uv.lock."""
    return isinstance(source, dict) and bool({"editable", "virtual", "directory"} & set(source))


def _npm(data: dict) -> Locked:
    found: Locked = {}
    if "packages" in data:                               # lockfileVersion 2 and 3
        for key, info in data["packages"].items():
            if "node_modules/" not in key or info.get("link") or not info.get("version"):
                continue
            name = info.get("name") or key.rpartition("node_modules/")[2]
            lic = info.get("license")
            found[(name, info["version"])] = lic if isinstance(lic, str) else ""
        return found

    def walk(deps: dict) -> None:
        for name, info in deps.items():
            version = str(info.get("version", ""))
            if version.startswith("npm:"):               # alias: "npm:real-name@1.2.3"
                name, _, version = version[4:].rpartition("@")
            if _EXACT_NPM.fullmatch(version):
                found[(name, version)] = ""
            walk(info.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return found


def _pnpm(text: str) -> Locked:
    found: Locked = {}
    section = re.search(r"(?ms)^packages:\s*$(.*?)(?=^\S|\Z)", text)
    for key in re.findall(r"(?m)^  '?/?([^\s':][^\s':]*(?::[^\s':]+)*)'?:\s*(?:\{.*)?$",
                          section.group(1) if section else ""):
        key = key.split("(")[0]
        m = (re.fullmatch(r"((?:@[^/]+/)?[^/@]+)/(\d[^_]*)(?:_.*)?", key)    # name/1.2.3
             or re.fullmatch(r"(@?[^@]+)@(\d[^_]*)(?:_.*)?", key))           # name@1.2.3
        if m:
            found[(m[1], m[2])] = ""
    return found


def _yarn(text: str) -> Locked:
    found: Locked = {}
    for header, version in re.findall(
            r'(?m)^("?[^\s#][^\n]*):\n(?:  [^\n]*\n)*?  version:? "?([^"\n]+)"?', text):
        first = header.split(",")[0].strip().strip('"')
        m = re.match(r"(@?[^@]+)@(.*)", first)
        if not m or re.match(r"(?:workspace|link|portal|file):", m[2]):
            continue
        alias = re.match(r"npm:(@?[^@]+)@", m[2])        # "x@npm:real-name@1.2.3"
        found[(alias[1] if alias else m[1], version.strip())] = ""
    return found


def read_package_json(path: Path) -> dict[str, str]:
    """{package: exact version or ""} for the dependencies a package.json declares."""
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    found: dict[str, str] = {}
    for group in ("dependencies", "optionalDependencies", "devDependencies"):
        for name, spec in (data.get(group) or {}).items() if isinstance(data, dict) else ():
            spec = str(spec)
            if re.match(r"(?:workspace|file|link|portal|\.|/)", spec):
                continue                                 # part of the project itself
            if spec.startswith("npm:"):
                name, _, spec = spec[4:].rpartition("@")
            found.setdefault(name, spec.lstrip("v") if _EXACT_NPM.fullmatch(spec) else "")
    return found
