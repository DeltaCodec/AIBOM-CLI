"""The report in a terminal that does not know every character."""
import os
import subprocess
import sys
from io import StringIO

import pytest
from rich.console import Console

from aibom.terminal import Steps, has_krill, print_report


def test_output_in_an_old_windows_encoding(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    env = os.environ | {"PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    for more, word in ([], "VERIFICAÇÃO INCOMPLETA".encode("cp1252")), (["--details"], b"REQUESTS"):
        done = subprocess.run([sys.executable, "-c", "from aibom.cli import main; main()", "scan", str(tmp_path), "--lang", "pt", "--no-cve", "--no-pypi",
                               "--no-hub", "--output", str(tmp_path / "bom.json"), *more], capture_output=True, env=env, timeout=60)
        assert done.returncode == 0 and word in done.stdout.upper(), done.stderr[-500:]


def console(**more):
    return Console(**{"file": StringIO(), "force_terminal": True, "color_system": "truecolor", "width": 100, "legacy_windows": False, "_environ": {}} | more)


def upgrade(package, command, **more):
    return {"level": "act_now", "kind": "upgrade", "package": package, "versions": ["1.0"], "direct": True, "to": "2.0", "flaws": 2, "critical": 0,
            "exploited": 0, "files": ["package-lock.json"], "summary": "", "command": command, "bigJump": False} | more


def shown(bom, lang="en", **more):
    c = console(**more)
    print_report(c, bom, "ACTION REQUIRED", "#e06c6c", "shop", lang, "b.json", ".")
    return c.file.getvalue()


@pytest.fixture(autouse=True)
def not_in_ci(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)


def test_krill_only_for_a_person_at_a_terminal(monkeypatch, minimal_bom):
    assert has_krill(console()) and "▀" in shown(minimal_bom)
    for other in {"force_terminal": False}, {"width": 50}, {"legacy_windows": True}, {"color_system": None}, {"no_color": True}:
        assert not has_krill(console(**other)) and "▀" not in shown(minimal_bom, **other)
    monkeypatch.setenv("CI", "true")
    assert not has_krill(console())


def to_do(actions, lang="en"):
    from aibom.terminal import _to_do
    return _to_do(actions, lang)


def test_one_command_for_the_upgrades_of_the_same_place(minimal_bom):
    from aibom.compliance.priorities import ACT
    actions = [a | {"level": ACT} for a in (
        upgrade("a", "npm install a@2.0"), upgrade("b", "npm install b@2.0", bigJump=True, exploited=1),
        upgrade("c", "npm install c@2.0", files=["web/package-lock.json"]), upgrade("d", "d>=2.0", files=["requirements.txt"]))]
    (_, title, notes, commands), web, python = to_do(actions)
    assert title == "Upgrade a and b" and commands == ["npm install a@2.0 b@2.0"]
    assert "4 serious flaws" in notes[0] and "REAL ATTACKS" in notes[0] and "version jump in b" in notes[1]
    assert web[2:] == (["2 serious flaws", "In web"], ["npm install c@2.0"]) and python[3] == ["d>=2.0"] and "In requirements.txt" in python[2]
    out = shown(minimal_bom | {"firstActions": actions}, color_system=None)
    assert "\n  npm install a@2.0 b@2.0" in out and "2 more to do: veribom dashboard" in out        # the first one, and where the others are


def test_command_of_a_hostile_package_is_not_offered(minimal_bom):
    from aibom.compliance.priorities import ACT
    out = shown(minimal_bom | {"firstActions": [upgrade("a;rm", "npm install a;rm -rf ~@2.0", level=ACT)]}, color_system=None)
    assert "npm install" not in out


def test_steps_are_silent_when_nobody_looks():
    for c, quiet in (console(force_terminal=False), False), (console(), True):
        with Steps(c, "shop", "en", quiet) as steps:
            steps.now("libraries")
        assert not c.file.getvalue()
    c = console()
    with Steps(c, "shop", "pt") as steps:
        steps.now("flaws")
        steps.stop()
        steps.start()
    assert "Consultando falhas" in c.file.getvalue()


def test_names_are_written_as_they_are():
    from aibom.compliance.priorities import REVIEW
    (_, _, notes, _), = to_do([{"level": REVIEW, "kind": "indirect", "packages": ["npm:cross-spawn==7.0.6"], "count": 1}])
    assert notes[0].startswith("cross-spawn 7.0.6") and notes[1].startswith("Another package brings them in")


def test_flaws_that_were_not_looked_up_are_not_called_none(minimal_bom):
    package = {"SPDXID": "SPDXRef-Dep-a", "name": "a", "direct": True}
    for unread, says in (0, "No known flaw"), (1, "Flaws not looked up"):
        bom = minimal_bom | {"elements": [package], "summary": {"cveNotChecked": {"failed": unread}}}
        assert says in shown(bom, color_system=None)
