"""What keeps a scanned project, which may be of a stranger, from acting on the computer of who scans it.

It must not choose which program runs, which file is written, or what the terminal does."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Where other programs run: the folder of Python itself. Not the current one, which may be the scanned project, nor the one of veribom, which Windows could not replace in an update
AWAY = sys.base_prefix
_OURS = b'"spdxVersion"'


class Refused(OSError):
    """A file that is not written, and why."""


def program(name: str) -> str | None:
    """The full path of a program of the system. Windows also looks in the current folder, which may be the scanned project."""
    here = Path.cwd().resolve()
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not folder or not os.path.isabs(folder) or Path(folder).resolve() == here:
            continue
        for ending in (os.environ.get("PATHEXT", ".EXE").split(os.pathsep) if os.name == "nt" else [""]):
            found = Path(folder) / (name if name.lower().endswith(ending.lower()) and ending else name + ending)
            if found.is_file() and os.access(found, os.X_OK):
                return str(found)
    return None


def run_module(module: str, *args: str, **options) -> subprocess.CompletedProcess:
    """`python -m module`, away from the current folder: Python would look for the module there first."""
    return subprocess.run([sys.executable, "-m", module, *args], cwd=AWAY, env={**_environment(), "PYTHONSAFEPATH": "1"}, **options)


def _environment() -> dict[str, str]:
    """The environment without the relative folders of PYTHONPATH, which would be read from the current one."""
    env = dict(os.environ)
    if paths := env.pop("PYTHONPATH", ""):
        if kept := [p for p in paths.split(os.pathsep) if os.path.isabs(p)]:
            env["PYTHONPATH"] = os.pathsep.join(kept)
    return env


def write(path: Path, text: str, append: bool = False) -> None:
    """Write a file whose name the person did not choose. A link there would lead to another file."""
    if path.is_symlink():
        raise Refused(f"{path} is a link, so it was not written")
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o666), "a" if append else "w", encoding="utf-8") as file:
        file.write(text)


def output_of_project(wanted: object, root: Path) -> Path:
    """Where the configuration of the project asks for the result: only a JSON file inside it, and never over another kind of file."""
    path = (root / str(wanted)).resolve()
    if not path.is_relative_to(root.resolve()) or path.suffix.lower() != ".json":
        raise Refused("output.path must be a .json file inside the project")
    if path.exists() and not (path.is_file() and _starts_as_ours(path)):
        raise Refused(f"output.path: {path.name} exists and is not a result of veribom")
    return path


def _starts_as_ours(path: Path) -> bool:
    with path.open("rb") as file:
        return _OURS in file.read(200)


def plain(value):
    """*value* with no control characters in its texts: they could move the cursor, or change what was already shown."""
    if isinstance(value, str):
        return _CONTROL.sub("", value)
    if isinstance(value, dict):
        return {plain(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return value


def repository(root: Path) -> Path:
    """The folder that the files of a project may refer to: the Git repository it is in, or itself."""
    root = root.resolve()
    return next((p for p in (root, *root.parents) if (p / ".git").exists()), root)
