from __future__ import annotations

import configparser
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


@dataclass
class Dependency:
    name: str
    version: str                       # "unknown" when no exact version could be resolved
    license: Optional[str] = None
    vulnerabilities: list[dict] = field(default_factory=list)
    installed: bool = True             # False: declared by the project but not installed here
    # "checked" | "failed" (lookup error) | "unresolved" (no exact version) | "not_checked"
    cve_status: str = "not_checked"


def scan_dependencies(project_path: str, issues: list[str] | None = None) -> list[Dependency]:
    """Collect the project's dependencies.

    When the project declares requirements, every declared package is reported,
    installed or not. Without any manifest, the whole environment is reported.
    Anything that could not be read is described in *issues*.
    CVE data is populated separately via scan_cves_direct().
    """
    if issues is None:
        issues = []
    declared = _read_requirements(project_path, issues)
    installed = _pip_freeze()

    if declared is None:
        if not installed:
            issues.append("No dependency manifest found and installed packages could not be listed")
        return [Dependency(name=n, version=v) for n, v in installed.items()]

    by_name = {canonicalize_name(n): (n, v) for n, v in installed.items()}
    deps: dict[tuple[str, str], Dependency] = {}
    for req in declared:
        key = canonicalize_name(req.name)
        inst_name, inst_version = by_name.get(key, (req.name, None))
        pin = _exact_pin(req.specifier)

        if not pin and req.marker is not None and not _marker_applies(req):
            continue   # e.g. "pywin32; sys_platform == 'win32'" on Linux

        if pin:
            # The pin is what the project ships; the scanner's environment may differ.
            version = pin
        elif inst_version and _satisfies(inst_version, req.specifier):
            version = inst_version
        else:
            version = "unknown"
        deps.setdefault((key, version), Dependency(
            name=inst_name, version=version, installed=inst_version is not None,
        ))

    # The same package may be declared twice, once loosely and once pinned: keep the pin.
    resolved = {key for key, version in deps if version != "unknown"}
    return [
        d for (key, version), d in deps.items()
        if version != "unknown" or key not in resolved
    ]


def _marker_applies(req: Requirement) -> bool:
    try:
        return req.marker.evaluate({"extra": ""})
    except Exception:
        return True


def _exact_pin(spec: SpecifierSet) -> Optional[str]:
    for s in spec:
        if s.operator in ("==", "===") and not s.version.endswith(".*"):
            return s.version
    return None


def _satisfies(version: str, spec: SpecifierSet) -> bool:
    if version == "editable":
        return True
    try:
        return spec.contains(version, prereleases=True)
    except Exception:
        return False


def _read_requirements(project_path: str, issues: list[str]) -> Optional[list[Requirement]]:
    """Return declared requirements, or None if the project has no manifest."""
    root = Path(project_path)
    reqs: list[Requirement] = []
    found = False

    seen: set[Path] = set()
    for req_file in sorted(root.glob("requirements*.txt")) + sorted(root.glob("requirements/*.txt")):
        found = True
        reqs.extend(_parse_requirements_txt(req_file, issues, seen))

    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        parsed = _parse_pyproject(pyproject, issues)
        if parsed is not None:
            found = True
            reqs.extend(parsed)

    setup_cfg = root / "setup.cfg"
    if setup_cfg.exists():
        parsed = _parse_setup_cfg(setup_cfg, issues)
        if parsed is not None:
            found = True
            reqs.extend(parsed)

    return reqs if found else None


def _parse_requirement(text: str, origin: str, issues: list[str]) -> Optional[Requirement]:
    try:
        return Requirement(text)
    except InvalidRequirement:
        pass
    # Bare URL or path: "git+https://host/org/pkg.git@v1#egg=pkg", "./libs/pkg"
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", text)
    if egg:
        name = egg.group(1)
    else:
        tail = re.split(r"[?#]", text)[0].rstrip("/").rsplit("/", 1)[-1]
        name = re.sub(r"\.git$", "", tail.split("@")[0])
    try:
        return Requirement(name)
    except InvalidRequirement:
        # Never echo the line itself: it may hold a URL with credentials.
        issues.append(f"{origin}: a requirement could not be parsed")
        return None


def _parse_requirements_txt(
    path: Path, issues: list[str], seen: set[Path] | None = None
) -> list[Requirement]:
    seen = set() if seen is None else seen
    resolved = path.resolve()
    if resolved in seen:
        return []
    seen.add(resolved)
    try:
        text = path.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError as exc:
        issues.append(f"{path.name}: could not be read ({type(exc).__name__})")
        return []

    reqs: list[Requirement] = []
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        include = re.match(r"(?:-r|--requirement)[\s=]*(\S+)$", line)
        if include:
            reqs.extend(_parse_requirements_txt(path.parent / include.group(1), issues, seen))
            continue
        editable = re.match(r"(?:-e|--editable)[\s=]*(\S+)$", line)
        if editable:
            line = editable.group(1)
            if re.match(r"\.(/|\[|$)", line) and not line.strip("./").split("[")[0]:
                continue   # "-e ." is the project itself
        elif line.startswith("-"):
            continue       # pip options (--index-url, -c constraints, ...)
        line = re.split(r"\s--(?:hash|config-settings|global-option)\b", line)[0].strip()
        req = _parse_requirement(line, path.name, issues)
        if req:
            reqs.append(req)
    return reqs


def _parse_pyproject(path: Path, issues: list[str]) -> Optional[list[Requirement]]:
    """Return requirements, or None when the file declares no project (tool config only)."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        issues.append(f"pyproject.toml: could not be read ({type(exc).__name__})")
        return []

    project = data.get("project")
    poetry = data.get("tool", {}).get("poetry")
    if project is None and poetry is None:
        return None

    reqs: list[Requirement] = []
    if project is not None:
        if "dependencies" in project.get("dynamic", []):
            issues.append("pyproject.toml: dependencies are dynamic and were not read")
        for dep in project.get("dependencies", []):
            req = _parse_requirement(dep, "pyproject.toml", issues)
            if req:
                reqs.append(req)
    if poetry is not None:
        for name, spec in poetry.get("dependencies", {}).items():
            if name.lower() == "python":
                continue
            version = spec.get("version", "") if isinstance(spec, dict) else spec
            req = _poetry_requirement(name, version)
            if req:
                reqs.append(req)
            else:
                issues.append(f"pyproject.toml: dependency '{name}' could not be parsed")
    return reqs


def _poetry_requirement(name: str, version: object) -> Optional[Requirement]:
    """Poetry specs: "1.2.3" is an exact pin; "^1.2" and "~1.2" have no PEP 440 form,
    so only their lower bound is kept."""
    v = version.strip() if isinstance(version, str) else ""
    if re.fullmatch(r"\d[\w.+!-]*", v):
        v = f"=={v}"
    elif re.fullmatch(r"[\^~]\s*\d[\w.+!-]*", v):
        v = f">={v[1:].strip()}"
    elif v == "*":
        v = ""
    try:
        return Requirement(f"{name}{v}")
    except InvalidRequirement:
        try:
            return Requirement(name)
        except InvalidRequirement:
            return None


def _parse_setup_cfg(path: Path, issues: list[str]) -> Optional[list[Requirement]]:
    """Return requirements, or None when the file has no install_requires."""
    cfg = configparser.ConfigParser(interpolation=None)
    try:
        cfg.read(path, encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError) as exc:
        issues.append(f"setup.cfg: could not be read ({type(exc).__name__})")
        return []
    if not cfg.has_option("options", "install_requires"):
        return None
    reqs: list[Requirement] = []
    raw = cfg.get("options", "install_requires").strip()
    if raw.startswith("file:"):
        issues.append("setup.cfg: install_requires points to a file and was not read")
        return reqs
    for line in raw.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line:
            req = _parse_requirement(line, "setup.cfg", issues)
            if req:
                reqs.append(req)
    return reqs


def _pip_freeze() -> dict[str, str]:
    packages: dict[str, str] = {}
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "freeze", "--all"],
            capture_output=True, text=True, timeout=60,
        )
        output = result.stdout
    except (subprocess.TimeoutExpired, OSError):
        output = ""
    for line in output.splitlines():
        line = line.strip()
        if "==" in line and not line.startswith("#"):
            name, version = line.split("==", 1)
            packages[name] = version
        elif " @ " in line:
            name = line.split(" @ ")[0].strip()
            packages[name] = "editable"
    return packages or _installed_distributions()


def _installed_distributions() -> dict[str, str]:
    """Fallback for environments without pip (uv, some containers)."""
    from importlib.metadata import distributions

    packages: dict[str, str] = {}
    for dist in distributions():
        name = dist.metadata["Name"]
        if name:
            packages.setdefault(name, dist.version)
    return packages
