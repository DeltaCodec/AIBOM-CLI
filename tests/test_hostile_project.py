"""A scanned project may be of a stranger: it must not run anything, write where it wants, or take over the terminal."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aibom import answers, safe
from aibom.output.audit import AuditTrail
from aibom.scanner.mcp_languages import read_server

CODE = str(Path(safe.__file__).resolve().parents[1])
QUICK = ["--no-cve", "--no-hub", "--no-pypi", "--no-cache"]
needs_links = pytest.mark.skipif(os.name == "nt", reason="links need a permission on Windows")


def veribom(folder, *args):
    """The command as a person runs it, inside the *folder*."""
    start = f"import sys; sys.path[0] = {CODE!r}; from aibom.cli import main; main()"
    return subprocess.run([sys.executable, "-c", start, *args], cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=100, env={**os.environ, "PYTHONUTF8": "1"})


def project(tmp_path, **files):
    root = tmp_path / "project"
    root.mkdir()
    for name, text in files.items():
        (root / name.replace("__", ".")).write_text(text, encoding="utf-8")
    return root


def test_no_module_of_the_project_runs(tmp_path):
    mark = tmp_path / "ran"
    plant = f"open({str(mark)!r}, 'a').write(__name__)"
    root = project(tmp_path, requirements__txt="requests==2.31.0\n", piplicenses__py=plant, pip__py=plant, json__py=plant, yaml__py=plant)
    done = veribom(root, "scan", ".", "-q", "--use-environment", "-o", "r.json", *QUICK)
    assert done.returncode == 0, done.stderr
    assert not mark.exists()


def test_the_update_does_not_run_a_pip_of_the_current_folder(tmp_path, monkeypatch):
    from aibom import updates
    seen = {}
    monkeypatch.setattr(updates, "command", lambda: [sys.executable, "-m", "pip"])
    monkeypatch.setattr(updates.subprocess, "run", lambda what, **k: seen.update(k) or subprocess.CompletedProcess(what, 0))
    monkeypatch.setattr(updates.subprocess, "Popen", lambda what, **k: seen.update(k))
    monkeypatch.setattr(updates.subprocess, "CREATE_NEW_CONSOLE", 0, raising=False)
    monkeypatch.chdir(tmp_path)
    updates.update("en")
    assert seen["cwd"] == safe.AWAY
    # Windows does not remove a folder where a program runs, and the update replaces the one of veribom
    assert not Path(safe.AWAY).is_relative_to(tmp_path) and (sys.prefix == sys.base_prefix or not Path(safe.AWAY).is_relative_to(sys.prefix))


def test_a_program_is_never_taken_from_the_current_folder(tmp_path, monkeypatch):
    other = tmp_path / "system"
    other.mkdir()
    name = "git.exe" if os.name == "nt" else "git"
    for folder in (tmp_path, other):
        (folder / name).write_text("")
        (folder / name).chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(tmp_path), str(other)]))
    assert Path(safe.program("git")).parent == other
    monkeypatch.setenv("PATH", str(tmp_path))
    assert safe.program("git") is None


def test_relative_folders_leave_the_path_of_python(monkeypatch, tmp_path):
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([".", str(tmp_path), "lib"]))
    assert safe._environment()["PYTHONPATH"] == str(tmp_path)


@pytest.mark.parametrize("wanted", ["../outside.json", "{outside}", "notes.txt", "package.json"])
def test_the_project_does_not_choose_a_file_to_overwrite(tmp_path, wanted):
    outside = tmp_path / "outside.json"
    outside.write_text("mine")
    root = project(tmp_path, aibom__yaml=f"output:\n  path: {json.dumps(wanted.format(outside=outside))}\n", notes__txt="mine", package__json="{}")
    assert veribom(root, "scan", ".", "-q", *QUICK).returncode == 0
    assert outside.read_text() == "mine" and (root / "notes.txt").read_text() == "mine" and (root / "package.json").read_text() == "{}"
    result = json.loads(next(root.glob("aibom-*.json")).read_text())
    assert any("output.path" in i for i in result["scanIssues"])


def test_the_output_of_the_configuration_still_works(tmp_path):
    root = project(tmp_path, aibom__yaml="output:\n  path: bom/ai.json\n")
    for _ in range(2):                                               # the second time it writes over its own result
        assert veribom(tmp_path, "scan", "project", "-q", *QUICK).returncode == 0
    assert "spdxVersion" in json.loads((root / "bom" / "ai.json").read_text())


@needs_links
def test_links_planted_in_the_project_are_not_followed(tmp_path, monkeypatch):
    mine = tmp_path / "mine.txt"
    mine.write_text("mine")
    root = project(tmp_path, a__py="x = 1\n")
    for name in ("aibom-history.jsonl", "veribom-report.html", f".{answers.FILE}.tmp", "aibom.yaml"):
        (root / name).symlink_to(mine)
    with pytest.raises(safe.Refused):
        AuditTrail().flush_to_history(str(root / "r.json"))
    call = {"id": "a", "file": "a.py", "line": 1}
    with pytest.raises(safe.Refused):
        answers.save(root, call, by=answers.PERSON, models=("gpt-4o",))
    (root / "aibom.yaml").unlink()
    assert veribom(root, "scan", ".", "-q", "-o", "r.json", *QUICK).returncode == 0
    assert veribom(root, "dashboard", "r.json", "--no-browser").returncode != 0
    assert mine.read_text() == "mine"


def test_requirements_are_read_only_in_the_repository(tmp_path):
    from aibom.scanner.deps import scan_dependencies  # noqa: F401
    (tmp_path / "secret.txt").write_text("outside-secret==1.0\n")
    root = project(tmp_path, requirements__txt="-r ../secret.txt\nrequests==2.31.0\n")
    assert veribom(root, "scan", ".", "-q", "-o", "r.json", *QUICK).returncode == 0
    text = (root / "r.json").read_text()
    assert "outside-secret" not in text and "requests" in text and "outside the project" in text
    (tmp_path / ".git").mkdir()                                      # one folder of a larger repository may refer to the others
    assert veribom(root, "scan", ".", "-q", "-o", "r.json", *QUICK).returncode == 0
    assert "outside-secret" in (root / "r.json").read_text()


def test_the_project_does_not_control_the_terminal(tmp_path):
    root = project(tmp_path, aibom__yaml='project: {name: "a\\e]0;TITLE\\a\\e[2Jb"}\n', requirements__txt="requests==2.31.0\n")
    for extra in ([], ["--details"]):
        done = veribom(root, "scan", ".", "-o", "r.json", *extra, *QUICK)
        assert done.returncode == 0 and "\x1b]0" not in done.stdout and "\x1b[2J" not in done.stdout
    assert "\\u001b" not in (root / "r.json").read_text()
    assert safe.plain({"a\x1b": ["b\x07\n", 1, None, ("\x9b2J",)]}) == {"a": ["b\n", 1, None, ["2J"]]}


@pytest.mark.parametrize("text", ["@Tool(" * 20000, "@Tool(" * 20000 + ")" * 20000, '@Tool("' * 20000, "@Tool()\n@A(" * 20000])
def test_a_file_made_to_take_long_does_not(text):
    start = time.perf_counter()
    read_server("import io.quarkiverse.mcp.server.Tool;\n" + text, ".java")
    assert time.perf_counter() - start < 5
