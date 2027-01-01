"""New versions of veribom itself."""
import json
import sys
from pathlib import Path

import pytest
import requests
from click.testing import CliRunner
from test_app import drive, options, project  # noqa: F401

from aibom import updates
from aibom.cli import main


@pytest.fixture
def pypi(monkeypatch):
    """PyPI as each test wants it, and how many times it was asked."""
    class Pypi:
        body, asked = {"info": {"version": "99.0.0"}}, 0

        def get(self, url, timeout):
            self.asked += 1
            if self.body is None:
                raise requests.ConnectionError
            return type("Answer", (), {"json": lambda _: self.body})()
    fake = Pypi()
    monkeypatch.setattr(updates.requests, "get", fake.get)
    monkeypatch.delenv("VERIBOM_NO_UPDATE_CHECK")
    monkeypatch.delenv("CI", raising=False)
    return fake


@pytest.mark.parametrize("body", [None, {}, [], {"info": None}, {"info": {"version": "not a version"}}, {"info": {"version": None}}])
def test_an_answer_that_cannot_be_read_is_no_version(pypi, body):
    pypi.body = body
    assert updates.latest() is None


def test_newer_and_due():
    assert updates.is_newer("99.0") and not updates.is_newer(updates.__version__) and not updates.is_newer("0.0.1") and not updates.is_newer(None)
    assert not updates.due({"checked": 1000}, 1000 + updates.A_DAY - 1) and updates.due({"checked": 1000}, 1000 + updates.A_DAY)
    assert updates.due(None) and updates.due({"checked": "x"}) and updates.due({"checked": 5000}, 1000)      # a clock that went back


def test_the_command_follows_how_it_was_installed(tmp_path, monkeypatch):
    monkeypatch.setattr(updates, "program", lambda name: f"/bin/{name}")
    monkeypatch.setattr(updates, "_editable", lambda: False)
    assert updates.command(tmp_path) == [sys.executable, "-m", "pip", "install", "--upgrade", "veribom"]
    (tmp_path / "pipx_metadata.json").touch()
    assert updates.command(tmp_path) == ["/bin/pipx", "upgrade", "veribom"]
    (tmp_path / "uv-receipt.toml").touch()
    assert updates.command(tmp_path) == ["/bin/uv", "tool", "install", "--force", "--upgrade", "veribom"]


def test_the_program_says_there_is_a_new_version_and_asks_once_a_day(project, pypi):  # noqa: F811
    async def steps(app, keys):
        for _ in range(100):
            if app.newer:
                break
            await keys.pause(0.02)
        assert options(app)[-1] == f"{len(options(app))}. Update to version 99.0.0" and options(app)[-2].endswith("Quit")
        await keys.press("up", "enter")
        await keys.pause()
        assert app.return_value == "update"
    drive(steps)
    assert json.loads((Path.home() / ".veribom" / "app.json").read_text())["update"]["latest"] == "99.0.0"

    async def again(app, keys):
        assert "Update" in options(app)[-1]                    # known from before, without asking
    drive(again)
    assert pypi.asked == 1


@pytest.mark.parametrize("name", ["VERIBOM_NO_UPDATE_CHECK", "CI"])
def test_it_can_be_turned_off(project, pypi, monkeypatch, name):  # noqa: F811
    monkeypatch.setenv(name, "1")

    async def steps(app, keys):
        await keys.pause(0.1)
        assert options(app)[-1].endswith("Quit")
    drive(steps)
    assert not pypi.asked


def test_without_internet_nothing_is_said(project, pypi):  # noqa: F811
    pypi.body = None

    async def steps(app, keys):
        await keys.pause(0.2)
        assert options(app)[-1].endswith("Quit")
    drive(steps)


def test_update_command(pypi, monkeypatch):
    ran = []
    monkeypatch.setattr(updates, "update", lambda lang: ran.append(lang) or 0)
    assert "→ 99.0.0" in CliRunner().invoke(main, ["update", "--lang", "en"]).output and ran == ["en"]
    pypi.body = {"info": {"version": updates.__version__}}
    assert "already have the last version" in CliRunner().invoke(main, ["update", "--lang", "en"]).output and len(ran) == 1
    pypi.body = None
    assert CliRunner().invoke(main, ["update", "--lang", "en"]).exit_code == 1


def test_a_failed_update_shows_the_command(monkeypatch, capsys):
    monkeypatch.setattr(updates.os, "name", "posix")
    monkeypatch.setattr(updates, "command", lambda: ["/nowhere/uv", "tool", "install"])
    assert updates.update("en") == 1 and "/nowhere/uv tool install" in capsys.readouterr().out
    monkeypatch.setattr(updates, "command", lambda: None)
    assert updates.update("en") == 1 and "git pull" in capsys.readouterr().out


def test_windows_line_keeps_a_path_with_spaces_whole():
    line = updates.in_another_window([r"C:\Users\Ana Maria\.local\bin\uv.exe", "tool", "install", "veribom"], "Done")
    assert r'& "C:\Users\Ana Maria\.local\bin\uv.exe" tool install veribom &&' in line and line.startswith('"') and ' /s /c "ping' in line and line.endswith('pause"')
