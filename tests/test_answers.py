"""What the code does not say, answered once: by a person, or suggested by Claude and accepted by a person."""
import asyncio
import json

import pytest
import yaml
from click.testing import CliRunner

from aibom import answers
from aibom.app import Ask, Menu, Veribom
from aibom.cli import main
from aibom.report import calls_line

CODE = """from openai import OpenAI
client = OpenAI()

def ask(q, cfg):
    return client.chat.completions.create(model=cfg.name, messages=[{"role": "user", "content": q}])
"""


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    folder = tmp_path / "shop"
    folder.mkdir()
    (folder / "app.py").write_text(CODE)
    return folder


def run(*args, code=0):
    result = CliRunner().invoke(main, [str(a) for a in args])
    assert result.exit_code == code, result.output
    return result.output


def questions(project, *more):
    return json.loads(run("ask", project, "--json", *more))["questions"]


def kept(project):
    return yaml.safe_load((project / answers.FILE).read_text(encoding="utf-8"))["answers"]


def scan(project, tmp_path):
    out = tmp_path / "bom.json"
    run("scan", project, "-o", out, "--no-cve", "--no-pypi", "--no-hub", "--no-cache", "--no-audit", "-q")
    return json.loads(out.read_text())


def test_question_answer_and_result(project, tmp_path):
    (q,) = questions(project)
    assert (q["file"], q["line"], q["state"]) == ("app.py", 5, "unknown") and any("cfg.name" in row["text"] for row in q["code"])
    run("ask", project, "--check", code=1)
    run("answer", q["id"], "--model", "gpt-4o-mini", "--why", "the settings page", "--path", project)
    assert questions(project) == []
    run("ask", project, "--check")
    bom = scan(project, tmp_path)
    assert bom["modelOfCalls"][0]["state"] == "answered" and bom["modelOfCalls"][0]["models"] == ["gpt-4o-mini"]
    assert [(e["name"], e["usage"]) for e in bom["elements"] if e.get("type") == "ai_model"] == [("gpt-4o-mini", "used")]
    assert "1 respondida à mão" in calls_line(bom["modelOfCalls"], "pt")


def test_the_answer_follows_the_call_and_ends_when_it_changes(project, tmp_path):
    (q,) = questions(project)
    run("answer", q["id"], "--model", "gpt-4o", "--path", project)
    (project / "app.py").write_text("# a new line\n\n" + CODE)
    assert questions(project) == []
    (project / "app.py").write_text(CODE.replace("cfg.name", "cfg.other"))
    (again,) = questions(project)
    assert again["id"] != q["id"]
    assert any("match no call" in issue for issue in scan(project, tmp_path)["scanIssues"])


def test_claude_suggests_and_a_person_decides(project, tmp_path):
    (q,) = questions(project)
    run("answer", q["id"], "--model", "gpt-4o", "--by", "claude", "--why", "config.py:3", "--path", project)
    bom = scan(project, tmp_path)
    assert bom["modelOfCalls"][0]["state"] == "suggested" and not [e for e in bom["elements"] if e.get("type") == "ai_model"]         # it does not count yet
    line = calls_line(bom["modelOfCalls"], "en")
    assert "no answer at app.py:5" in line and "1 suggestion from Claude to check" in line
    run("ask", project, "--check", code=1)
    run("answer", q["id"], "--model", "gpt-4o-mini", "--path", project)
    assert "already answered" in run("answer", q["id"], "--model", "gpt-4o", "--by", "claude", "--path", project, code=1)
    assert [(a["by"], a["models"]) for a in kept(project)] == [("person", ["gpt-4o-mini"])]


def test_two_equal_calls_are_two_questions(project):
    (project / "app.py").write_text(CODE + CODE.split("client = OpenAI()\n")[1].replace("def ask", "def again"))
    first, second = questions(project)
    run("answer", first["id"], "--model", "gpt-4o", "--path", project)
    assert [q["id"] for q in questions(project)] == [second["id"]]


@pytest.mark.parametrize("args", [(), ("--not-ai", "--model", "gpt-4o"), ("--model", "a b; rm -rf"), ("--model", "")])
def test_bad_answers_are_refused(project, args):
    (q,) = questions(project)
    run("answer", q["id"], *args, "--path", project, code=1)
    assert not (project / answers.FILE).exists()


def test_not_an_ai_call_leaves_the_count(project, tmp_path):
    (q,) = questions(project)
    run("answer", q["id"], "--not-ai", "--path", project)
    assert calls_line(scan(project, tmp_path)["modelOfCalls"], "en").startswith("0 of 0")


@pytest.mark.parametrize("text", ["answers: [{id: 1}]", "answers: 3", "[", "answers:\n- {id: abc, by: person, models: ['$(x)']}\n"])
def test_a_broken_file_is_said_and_never_written_over(project, tmp_path, text):
    (project / answers.FILE).write_text(text)
    assert any(answers.FILE in issue for issue in scan(project, tmp_path)["scanIssues"])
    (q,) = json.loads(CliRunner(mix_stderr=False).invoke(main, ["ask", str(project), "--json"]).stdout)["questions"] if "mix_stderr" in CliRunner.__init__.__code__.co_varnames else json.loads(
        CliRunner().invoke(main, ["ask", str(project), "--json"]).stdout)["questions"]
    run("answer", q["id"], "--model", "gpt-4o", "--path", project, code=1)
    assert (project / answers.FILE).read_text() == text


def test_the_names_in_the_answers_are_not_code(project):
    (q,) = questions(project)
    run("answer", q["id"], "--model", "gemini-2.5-flash", "--by", "claude", "--path", project)
    assert questions(project)[0]["candidates"] == []                  # the client is of OpenAI, which does not serve it
    from aibom.scanner.model_search import search
    assert search(str(project)).models == []


def test_a_path_outside_the_project_is_not_read(project, tmp_path):
    (tmp_path / "secret.txt").write_text("model = secret")
    assert answers.call_text(project, "../secret.txt", 1) == "?"


def drive(project, steps, lang="en"):
    async def go():
        calls = json.loads(run("ask", project, "--json"))["questions"]
        app = Veribom(lambda *_: "", lang, Ask(project, calls))
        async with app.run_test(size=(120, 40)) as keys:
            await keys.pause()
            await steps(app, keys)
    asyncio.run(go())


def test_answer_by_typing(project):
    async def steps(app, keys):
        labels = [str(app.screen.query_one(Menu).get_option_at_index(i).prompt) for i in range(app.screen.query_one(Menu).option_count)]
        assert labels[0].endswith("Type the name of the model")
        await keys.press("1", *"gpt-4o", "enter")
    drive(project, steps)
    assert kept(project)[0]["models"] == ["gpt-4o"] and kept(project)[0]["by"] == "person"


def test_accept_the_suggestion(project):
    (q,) = questions(project)
    run("answer", q["id"], "--model", "gpt-4o", "--by", "claude", "--why", "config.py:3", "--path", project)

    async def steps(app, keys):
        assert "gpt-4o" in str(app.screen.query_one(Menu).get_option_at_index(0).prompt)
        await keys.press("1")
    drive(project, steps)
    assert kept(project)[0]["by"] == "person" and kept(project)[0]["why"] == "config.py:3"


def test_skip_keeps_nothing(project):
    async def steps(app, keys):
        await keys.press("4")
    drive(project, steps)
    assert not (project / answers.FILE).exists()


def test_the_other_models_are_offered_with_a_suggestion(project):
    (project / "app.py").write_text(CODE + 'OTHERS = ["gpt-4o", "gpt-4o-mini", "gpt-4.1"]\n')
    (q,) = [q for q in questions(project, "--all")]
    run("answer", q["id"], "--model", "gpt-4o", "--by", "claude", "--path", project)
    assert {"gpt-4o-mini", "gpt-4.1"} <= set(questions(project)[0]["candidates"])


def test_from_the_result_of_a_scan(project, tmp_path):
    from aibom.app import Result
    bom, file = scan(project, tmp_path), tmp_path / "bom.json"

    async def go():
        app = Veribom(lambda *_: "", "en", Result(bom, project, file))
        async with app.run_test(size=(120, 40)) as keys:
            await keys.pause()
            keys_of = [k for k, _ in app.screen.items()]
            await keys.press(str(keys_of.index("ask") + 1))
            await keys.pause()
            assert isinstance(app.screen, Ask)
            await keys.press("1", *"gpt-4o", "enter")
            await keys.pause()
            assert isinstance(app.screen, Result) and "ask" not in [k for k, _ in app.screen.items()]
    asyncio.run(go())
    assert json.loads(file.read_text())["modelOfCalls"][0]["state"] == "answered"
