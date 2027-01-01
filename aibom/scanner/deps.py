from __future__ import annotations

import ast
import configparser
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Optional

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from aibom.safe import repository, run_module

from .lockfiles import (
    NPM_LOCKS,
    PYTHON_LOCKS,
    UNSUPPORTED_LOCKS,
    read_lock,
    read_package_json,
)
from .textfile import read_text

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


NPM = "npm:"      # prefix in the name of a JavaScript package, so "openai" can be both

_SKIP_DIRS = {
    ".git", ".hg", ".venv", "venv", "env", "node_modules", "site-packages", "__pycache__", ".tox",
    ".next", ".nuxt", "bower_components",
}


# "requirements-dev.txt", "tests/requirements.txt", "docs/package.json"
_DEV_FILE = re.compile(
    r"(?i)(?:^|/)(?:tests?|docs?|examples?|samples?|benchmarks?|demos?|evals?|scripts|notebooks|"
    r"tutorials?|cookbooks?|playground|\.github)/"
    r"|(?:^|/)(?:requirements[-_.]?)?(?:dev|develop|development|tests?|testing|lint|docs?|ci)"
    r"[-_.]?(?:requirements)?\.txt$")


@dataclass
class Dependency:
    name: str
    version: str                       # "unknown" when no exact version could be resolved
    license: Optional[str] = None
    vulnerabilities: list[dict] = field(default_factory=list)
    installed: bool = True             # False: declared by the project but not installed here
    # "checked" | "failed" (lookup error) | "unresolved" (no exact version) | "not_checked"
    cve_status: str = "not_checked"
    declared_in: list[str] = field(default_factory=list)     # manifests or lock files
    direct: bool = False      # the project itself asks for it, not only another package
    dev: bool = False         # only used to develop, test or document the project
    imported: bool = True     # the project's code imports it, as far as could be seen

    @property
    def ecosystem(self) -> str:
        return "npm" if self.name.startswith(NPM) else "PyPI"

    @property
    def package(self) -> str:
        """The name in its own registry."""
        return self.name.removeprefix(NPM)


def scan_dependencies(
    project_path: str, issues: list[str] | None = None, use_environment: bool = False,
) -> list[Dependency]:
    """Collect the Python and JavaScript dependencies declared anywhere in the project.

    Versions come from lock files or exact pins. Otherwise the version is "unknown": what
    happens to be installed next to this tool says nothing about the project, unless
    use_environment says that the tool runs in the project's own environment.
    Anything that could not be read is described in *issues*.
    CVE data is populated separately via scan_cves_direct().
    """
    issues = issues if issues is not None else []
    root = Path(project_path)
    installed = _pip_freeze() if use_environment else {}
    by_name = {canonicalize_name(n): (n, v) for n, v in installed.items()}
    found: dict[tuple[str, str], Dependency] = {}
    any_manifest = False

    def add(name: str, version: str, origin: Path, direct: bool, dev: bool | None,
            is_installed: bool = False, lic: str = "") -> None:
        key = (name if name.startswith(NPM) else canonicalize_name(name), version)
        where = origin.relative_to(root).as_posix()
        dev = bool(dev) or bool(_DEV_FILE.search(where))
        new = key not in found
        dep = found.setdefault(key, Dependency(name, version, lic or None, installed=is_installed))
        # Seen twice: one place that needs it in production is enough
        dep.direct, dep.dev = dep.direct or direct, dev if new else dep.dev and dev
        if where not in dep.declared_in:
            dep.declared_in.append(where)

    # Folders come before the ones inside them, so a lock file is known to its subfolders
    python_locks: dict[Path, set[str]] = {}
    npm_locks: dict[Path, set[str]] = {}

    def in_lock(name: str, folder: Path, locks: dict[Path, set[str]], dev: bool) -> bool:
        """Whether a lock file above gives the version of a declared package; marks it direct."""
        for p in (folder, *folder.parents):
            if name in locks.get(p, ()):
                where = p.relative_to(root).as_posix()
                same = [d for (n, _), d in found.items() if n == name
                        and any(PurePosixPath(m).parent.as_posix() == where for m in d.declared_in)]
                if not any(d.direct for d in same):      # else the lock file already says which
                    for d in same:
                        d.direct = True
                        d.dev = d.dev or dev
                return True
        return False

    for folder, names in _folders(root):
        for locks, prefix, seen in ((PYTHON_LOCKS, "", python_locks), (NPM_LOCKS, NPM, npm_locks)):
            for name in locks:
                if name not in names:
                    continue
                any_manifest = True
                locked = _guard(read_lock, folder / name, root, issues)
                if locked is None:
                    continue
                seen.setdefault(folder, set()).update(
                    prefix + n if prefix else canonicalize_name(n) for n, _ in locked)
                for (package, version), info in locked.items():
                    add(prefix + package, version, folder / name, bool(info.direct), info.dev,
                        lic=info.license)
        for name in UNSUPPORTED_LOCKS:
            if name in names and folder not in npm_locks:
                issues.append(f"{(folder / name).relative_to(root).as_posix()}: "
                              "lock file format not supported")

        declared = _read_requirements(folder, root, issues)
        if declared is not None:
            any_manifest = True
        for req, origin in declared or []:
            name = canonicalize_name(req.name)
            if in_lock(name, folder, python_locks, False):
                continue        # the lock file has the exact version
            inst_name, inst_version = by_name.get(name, (req.name, None))
            pin = _exact_pin(req.specifier)
            if not pin and req.marker is not None and not _marker_applies(req):
                continue        # e.g. "pywin32; sys_platform == 'win32'" on Linux
            if pin:
                # The pin is what the project ships; the environment may differ
                version = pin
            elif inst_version and _satisfies(inst_version, req.specifier):
                version = inst_version
            else:
                version = "unknown"
            add(inst_name, version, origin, name not in _brought_in(origin), False,
                inst_version is not None)

        if "package.json" in names:
            any_manifest = True
            for name, (version, dev) in (_guard(read_package_json, folder / "package.json", root, issues)
                                  or {}).items():
                if not in_lock(NPM + name, folder, npm_locks, dev):
                    add(NPM + name, version or "unknown", folder / "package.json", True, dev)

    if not any_manifest:
        if use_environment and installed:
            return [Dependency(name=n, version=v, direct=True) for n, v in installed.items()]
        issues.append("No dependency manifest found, so no dependency was checked. If this tool runs "
                      "in the project's own environment, use --use-environment")

    # The same package may be declared twice, once loosely and once pinned: keep the pin.
    resolved = {name for name, version in found if version != "unknown"}
    return [d for (name, version), d in found.items() if version != "unknown" or name not in resolved]


@lru_cache(maxsize=256)
def _brought_in(path: Path) -> frozenset[str]:
    """Packages a compiled requirements file marks as needed only by other packages.

    pip-compile and uv write "# via requests" for those, and "# via -r requirements.in" or
    "# via myapp (pyproject.toml)" for the ones the project itself asked for.
    """
    if path.suffix != ".txt":
        return frozenset()
    text = read_text(path)
    out = set()
    for name, notes in re.findall(
            r"(?m)^([A-Za-z0-9][\w.-]*)[^\n#]*((?:#[^\n]*)?(?:\n[ \t]+[^\n]*)*)", text):
        via = re.search(r"#\s*via\b(.*)", notes, re.S)
        if via and not re.search(r"(?:^|\s)-[rc]\s|\((?:pyproject\.toml|setup\.(?:py|cfg))\)|\.in\b", via[1]):
            out.add(canonicalize_name(name))
    return frozenset(out)


def _folders(root: Path) -> list[tuple[Path, set[str]]]:
    out = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        out.append((Path(folder), {f for f in files if not (Path(folder) / f).is_symlink()}))
    return out


def _guard(read, path: Path, root: Path, issues: list[str]):
    try:
        return read(path)
    except Exception as exc:
        issues.append(f"{path.relative_to(root).as_posix()}: could not be read ({type(exc).__name__})")
        return None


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


def _read_requirements(
    folder: Path, root: Path, issues: list[str],
) -> Optional[list[tuple[Requirement, Path]]]:
    """Return the Python requirements declared in a folder, or None if it has no manifest."""
    reqs: list[tuple[Requirement, Path]] = []
    found = False

    seen: set[Path] = set()
    limit = repository(root)
    files = sorted(folder.glob("requirements*.txt"))
    if folder.name == "requirements":
        files = sorted(folder.glob("*.txt"))
    for req_file in files:
        found = True
        reqs += [(r, req_file) for r in _parse_requirements_txt(req_file, issues, seen, limit)]

    for name, parse in (("pyproject.toml", _parse_pyproject), ("setup.cfg", _parse_setup_cfg),
                        ("setup.py", _parse_setup_py)):
        path = folder / name
        if path.is_file():
            before = len(issues)
            parsed = parse(path, issues)
            where = path.parent.relative_to(root).as_posix()
            if where != ".":
                issues[before:] = [f"{where}/{i}" for i in issues[before:]]
            if parsed is not None:
                found = True
                reqs += [(r, path) for r in parsed]
    return reqs if found else None


def _parse_setup_py(path: Path, issues: list[str]) -> Optional[list[Requirement]]:
    """Read install_requires when it is written out in setup.py. The file is never run."""
    try:
        tree = ast.parse(read_text(path))
    except (OSError, SyntaxError, ValueError) as exc:
        issues.append(f"setup.py: could not be read ({type(exc).__name__})")
        return []
    names = {t.id: n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
             for t in n.targets if isinstance(t, ast.Name)}
    value = next((k.value for n in ast.walk(tree) if isinstance(n, ast.Call)
                  for k in n.keywords if k.arg == "install_requires"), None)
    if value is None:
        return None
    value = names.get(value.id, value) if isinstance(value, ast.Name) else value
    try:
        lines = ast.literal_eval(value)
    except ValueError:
        issues.append("setup.py: install_requires is computed when it runs and was not read")
        return []
    lines = lines.splitlines() if isinstance(lines, str) else lines
    reqs = [_parse_requirement(str(line).strip(), "setup.py", issues) for line in lines if str(line).strip()]
    return [r for r in reqs if r]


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
        path = re.split(r"[?#]", text)[0].rstrip("/")
        # "github.com/org/repo/archive/1.2.zip" is a copy of "repo", not a package "1.2.zip"
        path = re.sub(r"/(?:archive|zipball|tarball|releases)/.*$", "", path)
        tail = path.rsplit("/", 1)[-1]
        name = re.sub(r"\.git$|(?:-\d[\w.]*)?\.(?:zip|whl|tar\.gz|tgz)$", "", tail.split("@")[0])
        name = re.sub(r"-\d.*$", "", name) if tail.endswith(".whl") else name
    try:
        return Requirement(name)
    except InvalidRequirement:
        # Never echo the line itself: it may hold a URL with credentials.
        issues.append(f"{origin}: a requirement could not be parsed")
        return None


def _parse_requirements_txt(
    path: Path, issues: list[str], seen: set[Path] | None = None, limit: Path | None = None
) -> list[Requirement]:
    seen = set() if seen is None else seen
    resolved = path.resolve()
    if resolved in seen:
        return []
    seen.add(resolved)
    if limit and not resolved.is_relative_to(limit):
        issues.append("requirements: a file outside the project was not read")
        return []
    try:
        text = read_text(path)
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
            reqs.extend(_parse_requirements_txt(path.parent / include.group(1), issues, seen, limit))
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
        data = tomllib.loads(read_text(path))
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
        extras = project.get("optional-dependencies") or {}
        own = canonicalize_name(str(project.get("name", "")))
        for dep in [*project.get("dependencies", []), *(d for g in extras.values() for d in g)]:
            req = _parse_requirement(dep, "pyproject.toml", issues)
            if req and canonicalize_name(req.name) != own:      # "x[all]" inside x's own extras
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
        result = run_module("pip", "freeze", "--all", capture_output=True, text=True, timeout=60)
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
