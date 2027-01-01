"""New versions of veribom itself: whether there is one, and how to install it.

The only thing asked is the public page of veribom on PyPI, at most once a day, by the full-screen program.
Nothing about the person or their projects goes with it. VERIBOM_NO_UPDATE_CHECK=1 turns it off."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path

import requests
from packaging.version import InvalidVersion, Version

from aibom import __version__
from aibom.safe import program

PAGE = "https://pypi.org/pypi/veribom/json"
A_DAY = 24 * 60 * 60


def allowed() -> bool:
    return not (os.environ.get("VERIBOM_NO_UPDATE_CHECK") or os.environ.get("CI"))


def is_newer(version: object) -> bool:
    try:
        return Version(str(version)) > Version(__version__)
    except InvalidVersion:
        return False


def latest(timeout: float = 5) -> str | None:
    """The version on PyPI, or None when it could not be read."""
    try:
        found = requests.get(PAGE, timeout=timeout).json()["info"]["version"]
        return str(Version(found))
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None


def due(saved: object, now: float | None = None) -> bool:
    """Whether a day has gone by since the last time it was asked."""
    now = time.time() if now is None else now
    checked = saved.get("checked") if isinstance(saved, dict) else None
    return not (isinstance(checked, (int, float)) and 0 <= now - checked < A_DAY)


def _editable() -> bool:
    try:
        return bool(json.loads(distribution("veribom").read_text("direct_url.json") or "{}").get("dir_info", {}).get("editable"))
    except (PackageNotFoundError, ValueError, OSError):
        return False


def command(prefix: Path | None = None) -> list[str] | None:
    """What installs the last version, in the same way this one was installed. None for a copy of the code."""
    prefix = prefix or Path(sys.prefix)
    if (prefix / "uv-receipt.toml").is_file():
        usual = Path.home() / ".local" / "bin" / ("uv.exe" if os.name == "nt" else "uv")
        uv = program("uv") or (str(usual) if usual.is_file() else "uv")
        # Not `uv tool upgrade`: that one goes back to the address veribom came from, which may be an old test version
        return [uv, "tool", "install", "--force", "--upgrade", "veribom"]
    if (prefix / "pipx_metadata.json").is_file():
        return [program("pipx") or "pipx", "upgrade", "veribom"]
    return None if _editable() else [sys.executable, "-m", "pip", "install", "--upgrade", "veribom"]


_T = {
    "source": ("Este veribom roda a partir de uma cópia do código. Atualize com git pull.", "This veribom runs from a copy of the code. Update it with git pull."),
    "doing": ("Atualizando o veribom...", "Updating veribom..."),
    "done": ("Pronto. Para abrir, digite: veribom", "Done. To open it, type: veribom"),
    "window": ("O veribom vai ser atualizado em outra janela, porque o Windows não troca um programa aberto.", "veribom will be updated in another window, because Windows does not replace an open program."),
    "failed": ("Não consegui atualizar. Tente este comando:", "Could not update. Try this command:"),
}


def in_another_window(what: list[str], done: str) -> str:
    """For Windows: wait two seconds for this program to close, install, and leave the result on the screen."""
    return f'"{os.environ.get("COMSPEC", "cmd")}" /s /c "ping -n 3 127.0.0.1 >nul & {subprocess.list2cmdline(what)} && echo. && echo {done} & echo. & pause"'


def update(lang: str) -> int:
    """Install the last version. Returns 0 when it worked, or when Windows took it over."""
    def say(key: str) -> str:
        return _T[key][lang == "en"]

    what = command()
    if not what:
        print(say("source"))
        return 1
    away = str(Path(sys.executable).parent)                          # not the current folder, which may be the project of a stranger with a pip.py
    try:
        if os.name == "nt":
            subprocess.Popen(in_another_window(what, say("done")), creationflags=subprocess.CREATE_NEW_CONSOLE, cwd=away)
            print(say("window"))
            return 0
        print(say("doing"), flush=True)
        if subprocess.run(what, cwd=away).returncode == 0:
            print(say("done"))
            return 0
    except OSError:
        pass
    print(say("failed"), subprocess.list2cmdline(what), sep="\n  ")
    return 1
