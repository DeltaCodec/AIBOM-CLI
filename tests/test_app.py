"""The full-screen program, driven by keys as a person would."""
import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from aibom import app as program
from aibom.app import Home, Menu, Result, Scanning, Veribom, is_a_project, result_file, run_scan
from aibom.cli import main


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    folder = tmp_path / "shop"
    (folder / "src").mkdir(parents=True)
    (folder / "app.py").write_text("from openai import OpenAI\nOpenAI().chat.completions.create(model='gpt-4o', messages=[])\n")
    monkeypatch.chdir(folder)
    return folder


def drive(steps, scan=None, lang="en", size=(120, 30)):
    """Run the program and give *steps* the keyboard."""
    async def go():
        app = Veribom(scan or fake, lang)
        async with app.run_test(size=size) as keys:
            await keys.pause()
            await steps(app, keys)
    asyncio.run(go())


BOM = {"name": "AI-BOM: shop v0.0.0", "spdxVersion": "SPDX-3.0", "elements": [], "summary": {}, "firstActions": [], "llmApiCalls": []}


def fake(project, out, lang, step):
    step("Reading the packages")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(BOM))
    return ""


async def until(app, keys, screen):
    for _ in range(300):
        if isinstance(app.screen, screen):
            await keys.pause()
            return
        await keys.pause(0.02)
    raise AssertionError(f"still in {app.screen}")


def options(app):
    menu = app.screen.query_one(Menu)
    return [str(menu.get_option_at_index(i).prompt) for i in range(menu.option_count)]


def test_scan_look_and_come_back(project):
    async def steps(app, keys):
        assert options(app)[0] == "1. Scan this folder"
        await keys.press("enter")
        await until(app, keys, Result)
        assert result_file(project).is_file() and not list(project.glob("*.json"))          # nothing is written in the project
        await keys.press("1", "escape", "2", "escape")
        assert isinstance(app.screen, Result)
        await keys.press("4")                                                                # unless it is asked
        await keys.pause()
        assert len(list(project.glob("aibom-*.json"))) == 1
        await keys.press("escape")
        await keys.pause()
        assert isinstance(app.screen, Home) and options(app)[2].startswith("3. Open shop")
        await keys.press("3")
        await until(app, keys, Result)
    drive(steps)


def test_a_scan_that_fails_says_why_and_lets_go_back(project):
    async def steps(app, keys):
        await keys.press("enter")
        await keys.pause(0.3)
        assert isinstance(app.screen, Scanning) and app.screen.error == "ValueError: [bold]no"
        await keys.press("enter")
        await keys.pause()
        assert isinstance(app.screen, Home)
    drive(steps, scan=lambda *_: "ValueError: [bold]no")


def test_walk_to_a_folder_or_paste_it(project):
    seen = []

    def scan(folder, out, lang, step):
        seen.append(folder)
        return fake(folder, out, lang, step)

    async def steps(app, keys):
        await keys.press("2", "4", "1")                       # another folder, src/, scan it
        await until(app, keys, Result)
        await keys.press("escape", "2", "2")
        app.screen.query_one("#typed").value = f'"{project}"'
        await keys.press("enter")
        await until(app, keys, Result)
    drive(steps, scan)
    assert seen == [project / "src", project]


def test_the_folder_where_a_terminal_opens_is_not_offered(project, monkeypatch):
    assert is_a_project(project) and not is_a_project(Path.home()) and not is_a_project(Path(project.anchor))
    monkeypatch.chdir(Path.home())

    async def steps(app, keys):
        assert options(app)[0] == "1. Choose the folder of the project"
    drive(steps)


def test_language_is_kept(project):
    async def change(app, keys):
        await keys.press("3")
        assert options(app)[0] == "1. Escanear esta pasta"
    drive(change, lang=None if program.default_language() == "en" else "en")

    async def after(app, keys):
        assert app.lang == "pt"
    drive(after, lang=None)


def test_the_real_scan(project):
    said = []
    out = result_file(project)
    assert run_scan(project, out, "en", said.append) == "" and "Reading the packages" in said
    assert "gpt-4o" in out.read_text(encoding="utf-8")


def test_without_a_terminal_it_is_only_help():
    result = CliRunner().invoke(main, [])
    assert result.exit_code == 0 and "scan" in result.output and "dashboard" in result.output


@pytest.mark.parametrize("size", [(80, 24), (60, 16), (200, 60)])
def test_every_screen_in_any_size(project, size):
    async def steps(app, keys):
        await keys.press("enter")
        await until(app, keys, Result)
        await keys.press("pagedown", "1", "enter", "escape", "2", "down", "escape", "escape", "2", "escape")
        await keys.pause()
        assert isinstance(app.screen, Home) and app.screen.query_one(Menu).region.height > 2
    drive(steps, size=size)


FLAWS = {"npm:next==15.0.0": [
    {"vulnId": "GHSA-aaaa-bbbb-cccc", "cveId": "CVE-2026-2", "severity": "HIGH", "cvssScore": 8.1, "summary": "[red]second", "fixVersions": ["15.5.28"]},
    {"vulnId": "GHSA-dddd-eeee-ffff", "cveId": "CVE-2026-1", "severity": "MODERATE", "cvssScore": 5, "summary": "used in attacks", "exploited": True, "fixVersions": []}],
    "requests==2.0": [{"vulnId": "x y/../z", "severity": None, "summary": None}]}


def test_each_flaw_can_be_read_and_its_advisory_opened(project, monkeypatch):
    opened = []
    monkeypatch.setattr(program.webbrowser, "open", opened.append)

    def scan(folder, out, lang, step):
        fake(folder, out, lang, step)
        out.write_text(json.dumps(BOM | {"cvesByPackage": FLAWS}))
        return ""

    async def steps(app, keys):
        await keys.press("enter")
        await until(app, keys, Result)
        assert options(app)[1] == "2. See the flaws (3)"
        await keys.press("2")
        await keys.pause()
        assert options(app) == ["1. next 15.0.0  2", "2. requests 2.0  1", "3. Back"]
        await keys.press("1")
        await keys.pause()
        assert options(app)[:2] == ["1. CVE-2026-1  medium 5", "2. CVE-2026-2  high 8.1"]       # used in attacks first
        await keys.press("2", "escape", "2", "1")                                               # the last one has no page to open
        await keys.pause()
    drive(steps, scan)
    assert opened == ["https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"]
