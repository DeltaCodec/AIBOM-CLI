"""Readers for lock files and JavaScript manifests: (package, version) pairs, as written."""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

from .textfile import read_text

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


@dataclass
class LockedPackage:
    license: str = ""
    direct: bool | None = None       # chosen by the project itself; None: the file does not say
    dev: bool | None = None          # only used to develop it; None: the file does not say


Locked = dict[tuple[str, str], LockedPackage]

PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock")
NPM_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock")
UNSUPPORTED_LOCKS = ("bun.lock", "bun.lockb")
_NPM_GROUPS = ("dependencies", "optionalDependencies", "devDependencies")
_EXACT_NPM = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")


def read_lock(path: Path) -> Locked:
    text = read_text(path)
    if path.name == "Pipfile.lock":
        data = json.loads(text)
        found: Locked = {}
        for group, dev in (("default", False), ("develop", True)):
            for name, info in (data.get(group) or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    found.setdefault((name, str(info["version"]).lstrip("=")), LockedPackage(dev=dev))
        return found
    if path.name in PYTHON_LOCKS:
        return _python(tomllib.loads(text).get("package", []))
    if path.name == "pnpm-lock.yaml":
        return _pnpm(text)
    if path.name == "yarn.lock":
        return _yarn(text)
    return _npm(json.loads(text))


def _is_local(source: object) -> bool:
    """The project's own packages appear in its uv.lock."""
    return isinstance(source, dict) and bool({"editable", "virtual", "directory"} & set(source))


def _python(packages: list[dict]) -> Locked:
    found: Locked = {}
    for p in packages:
        if p.get("version") and not _is_local(p.get("source")):
            groups = p.get("groups") or ([p["category"]] if p.get("category") else None)   # Poetry
            found[(p["name"], str(p["version"]))] = LockedPackage(
                dev="main" not in groups if groups else None)

    # uv.lock lists the project's own packages too, so what they lead to can be followed
    own = [p for p in packages if _is_local(p.get("source"))]
    if own:
        by_name: dict[str, list[dict]] = {}
        for p in packages:
            by_name.setdefault(p["name"], []).append(p)
        runtime = [d for p in own for d in _uv_needs(p)]
        develop = [d for p in own for g in (p.get("dev-dependencies") or {}).values() for d in g]
        in_production = _reachable(runtime, by_name)
        for (name, version), package in found.items():
            package.dev = (name, version) not in in_production
            package.direct = any(d["name"] == name and d.get("version", version) == version
                                 for d in (*runtime, *develop))
    return found


def _uv_needs(package: dict) -> list[dict]:
    extras = (package.get("optional-dependencies") or {}).values()
    return [*(package.get("dependencies") or []), *(d for g in extras for d in g)]


def _reachable(start: list[dict], by_name: dict[str, list[dict]]) -> set[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    pending = list(start)
    while pending:
        need = pending.pop()
        for p in by_name.get(need["name"], []):
            key = (p["name"], str(p.get("version")))
            if key not in seen and need.get("version", p.get("version")) == p.get("version"):
                seen.add(key)
                pending += _uv_needs(p)
    return seen


def _npm(data: dict) -> Locked:
    found: Locked = {}
    if "packages" in data:                               # lockfileVersion 2 and 3
        chosen = {name for key, info in data["packages"].items() if "node_modules/" not in key
                  for group in _NPM_GROUPS for name in (info.get(group) or {})}
        for key, info in data["packages"].items():
            if "node_modules/" not in key or info.get("link") or not info.get("version"):
                continue
            folder = key.rpartition("node_modules/")[2]
            lic = info.get("license")
            # Nested copies ("node_modules/a/node_modules/b") belong to another package
            direct = folder in chosen and key.count("node_modules/") == 1
            _merge(found, (info.get("name") or folder, info["version"]), LockedPackage(
                lic if isinstance(lic, str) else "", direct,
                bool(info.get("dev"))))              # "devOptional" is also an optional part of what ships
        return found

    def walk(deps: dict) -> None:
        for name, info in deps.items():
            version = str(info.get("version", ""))
            if version.startswith("npm:"):               # alias: "npm:real-name@1.2.3"
                name, _, version = version[4:].rpartition("@")
            if _EXACT_NPM.fullmatch(version):
                _merge(found, (name, version), LockedPackage(dev=bool(info.get("dev"))))
            walk(info.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return found


def _merge(found: Locked, key: tuple[str, str], new: LockedPackage) -> None:
    """The same version may be installed twice: once is enough to be direct or in production."""
    old = found.setdefault(key, new)
    if old is not new:
        old.license = old.license or new.license
        old.direct = bool(old.direct or new.direct) if None not in (old.direct, new.direct) else None
        old.dev = bool(old.dev and new.dev)


def _pnpm(text: str) -> Locked:
    found: Locked = {}
    section = re.search(r"(?ms)^packages:\s*$(.*?)(?=^\S|\Z)", text)
    for key in re.findall(r"(?m)^  '?/?([^\s':][^\s':]*(?::[^\s':]+)*)'?:\s*(?:\{.*)?$",
                          section.group(1) if section else ""):
        key = key.split("(")[0]
        m = (re.fullmatch(r"((?:@[^/]+/)?[^/@]+)/(\d[^_]*)(?:_.*)?", key)    # name/1.2.3
             or re.fullmatch(r"(@?[^@]+)@(\d[^_]*)(?:_.*)?", key))           # name@1.2.3
        if m:
            found[(m[1], m[2])] = LockedPackage()
    for key in _pnpm_dev_only(text) & set(found):
        found[key].dev = True
    return found


def _pnpm_dev_only(text: str) -> set[tuple[str, str]]:
    """The packages that only development needs. One that cannot be placed is not among them."""
    try:
        data = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except yaml.YAMLError:
        return set()

    def parts(key: str) -> tuple[str, str]:
        name, _, version = key.split("(")[0].lstrip("/").rpartition("@")
        return name, version
    snapshots = data.get("snapshots") if isinstance(data, dict) else None
    if not isinstance(snapshots, dict):                  # before version 9 each package says it
        packages = data.get("packages") if isinstance(data, dict) else None
        if not isinstance(packages, dict):
            return set()
        # name@1.2.3 or name/1.2.3
        named = {k: parts(k) if parts(k)[0] else tuple(k.lstrip("/").split("_")[0].rsplit("/", 1)) for k in packages}
        return {named[k] for k, p in packages.items() if (p or {}).get("dev")} - {
            named[k] for k, p in packages.items() if not (p or {}).get("dev")}

    def reached(groups: tuple[str, ...]) -> set[str]:
        pending = [(n, str(d.get("version", ""))) for project in (data.get("importers") or {}).values() for g in groups
                   for n, d in ((project or {}).get(g) or {}).items() if isinstance(d, dict)]
        seen: set[str] = set()
        while pending:
            name, version = pending.pop()
            # "4.3.6(react@19.0.0)", or "real-name@4.3.6" when it has another name here
            key = next((k for k in (f"{name}@{version}", version) if k in snapshots), None)
            if key and key not in seen:
                seen.add(key)
                for g in ("dependencies", "optionalDependencies"):
                    pending += [(n, str(v)) for n, v in ((snapshots[key] or {}).get(g) or {}).items()]
        return seen
    shipped = {parts(k) for k in reached(("dependencies", "optionalDependencies"))}
    return {parts(k) for k in reached(("devDependencies",))} - shipped


def _yarn(text: str) -> Locked:
    found: Locked = {}
    for header, version in re.findall(
            r'(?m)^("?[^\s#][^\n]*):\n(?:  [^\n]*\n)*?  version:? "?([^"\n]+)"?', text):
        first = header.split(",")[0].strip().strip('"')
        m = re.match(r"(@?[^@]+)@(.*)", first)
        if not m or re.match(r"(?:workspace|link|portal|file):", m[2]):
            continue
        alias = re.match(r"npm:(@?[^@]+)@", m[2])        # "x@npm:real-name@1.2.3"
        found[(alias[1] if alias else m[1], version.strip())] = LockedPackage()
    return found


def read_package_json(path: Path) -> dict[str, tuple[str, bool]]:
    """{package: (exact version or "", development only)} declared in a package.json."""
    data = json.loads(read_text(path))
    found: dict[str, tuple[str, bool]] = {}
    for group in _NPM_GROUPS:
        for name, spec in (data.get(group) or {}).items() if isinstance(data, dict) else ():
            spec = str(spec)
            if re.match(r"(?:workspace|file|link|portal|\.|/)", spec):
                continue                                 # part of the project itself
            if spec.startswith("npm:"):
                name, _, spec = spec[4:].rpartition("@")
            version = spec.lstrip("v") if _EXACT_NPM.fullmatch(spec) else ""
            found.setdefault(name, (version, group == "devDependencies"))
    return found
