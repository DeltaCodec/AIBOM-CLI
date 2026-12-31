"""The page written by `veribom dashboard`."""
import json
import re
from pathlib import Path

import pytest
from click.testing import CliRunner
from test_languages import _EN, _PT, full_bom

from aibom.cli import main
from aibom.panel import build, render
from aibom.scanner.llm_apis import _COUNTRY

PANEL = Path(__file__).parent.parent / "aibom" / "panel"


def headline(bom, lang="en"):
    return "".join(text for text, _ in build(bom)["text"][lang]["headline"])


def call(**values):
    return {"provider": "OpenAI", "providerCountry": "US", "file": "app/chat.py", "line": 3, "content": "user_content", "personalFields": [],
            "userContent": [{"kind": "typed", "where": "app/chat.py:1", "proven": True}]} | values


def test_both_languages(minimal_bom):
    data = build(full_bom(minimal_bom))

    def words(node):
        if isinstance(node, str):
            return [node]
        return [w for n in (node.values() if isinstance(node, dict) else node if isinstance(node, (list, tuple)) else []) for w in words(n)]
    pt, en = words(data["text"]["pt"]), words(data["text"]["en"])
    assert "Falta a base legal." in pt and "The legal basis is missing." in en
    assert not [w for w in en if " " in w and _PT.search(w)]
    assert not [w for w in pt if " " in w and _EN.search(re.sub(r"--[\w-]+|\bdatasets?\b", "", w))]


def test_every_text_of_the_script_has_two_languages():
    script = (PANEL / "panel.js").read_text(encoding="utf-8")
    table = script[script.index("const W={"):script.index("\n};")]
    pairs = dict(re.findall(r'(\w+):\[("(?:[^"\\]|\\.)*","(?:[^"\\]|\\.)*")\]', table))
    assert len(pairs) == len(re.findall(r"\w+:\[", table)) > 80
    for key, pair in pairs.items():
        pt, en = json.loads(f"[{pair}]")
        assert pt and en and set(re.findall(r"\{\d\}", pt)) == set(re.findall(r"\{\d\}", en)), key
    assert not set(re.findall(r'\bw\("(\w+)"[,)]', script)) - set(pairs)


def test_headline(minimal_bom):
    assert headline(minimal_bom | {"name": "AI-BOM: demo v0.0.0", "llmApiCalls": [call()]}) == "demo sends what people type to OpenAI, a US company."
    likely = call(userContent=[{"kind": "typed", "where": "a.py:1", "proven": False}])
    assert "probably sends" in headline(minimal_bom | {"llmApiCalls": [likely]})
    assert "provavelmente envia" in headline(minimal_bom | {"llmApiCalls": [likely]}, "pt")
    apart = call(userContent=[{"kind": "typed", "where": "a.py:1", "proven": False, "linked": False}])
    assert "was not seen" in headline(minimal_bom | {"llmApiCalls": [apart]}) and "sends" not in headline(minimal_bom | {"llmApiCalls": [apart]})
    assert "does not show what is sent" in headline(minimal_bom | {"llmApiCalls": [call(content="undetermined", userContent=[])]})
    assert headline(minimal_bom).startswith("No use of AI that veribom recognises")
    assert headline(minimal_bom | {"aiNotAnalyzed": ["run.py"]}).endswith("shows signs of AI use in run.py. Who receives the data, and which data, is unknown.")


def also(bom, lang="en"):
    return "".join(text for text, _ in build(bom)["text"][lang]["also"])


def test_fixed_text_is_no_reassurance(minimal_bom):
    fixed = minimal_bom | {"llmApiCalls": [call(content="fixed", userContent=[])]}
    assert headline(fixed).endswith("The calls that were found hold only fixed text.") and "personal" not in headline(fixed)


def test_the_top_names_every_company(minimal_bom):
    likely = [{"kind": "typed", "where": "a.py:1", "proven": False}]
    bom = minimal_bom | {"llmApiCalls": [call(), call(provider="Groq", file="b.py", userContent=likely),
                                         call(provider="Mistral AI", providerCountry="FR", file="c.py", content="undetermined", userContent=[])]}
    assert "to OpenAI, a US company." in headline(bom)
    assert also(bom) == "It probably also sends what people type to Groq. It also uses Mistral AI, but the code does not show what it receives."
    assert also(bom, "pt") == ("Provavelmente também envia o que as pessoas digitam para a Groq. "
                               "Também usa a Mistral AI, mas o código não deixa ver o que ela recebe.")
    voice = minimal_bom | {"llmApiCalls": [call(), call(file="b.py", userContent=[likely[0] | {"kind": "voice"}])]}
    assert also(voice) == "It probably also sends the voice. "


def test_names_of_the_code_become_plain_words(minimal_bom):
    fields = [{"field": "firstName", "category": "name", "label": "person's name", "sensitive": False, "source": "", "seenAt": "a.py:1"}]
    bom = minimal_bom | {"name": "AI-BOM: x v0.0.0", "llmApiCalls": [call(content="personal", personalFields=fields, userContent=[])]}
    assert headline(bom, "pt") == "O x envia nome para a OpenAI, empresa dos Estados Unidos."
    assert build(bom)["flows"][0]["fields"] == [["firstName", "nome", "name"]]


def test_every_category_of_data_has_plain_words():
    from aibom.panel import _DATA
    from aibom.scanner.personal_data import CATEGORIES
    assert {c.id for c in CATEGORIES} == set(_DATA)


def test_calls_of_one_file_are_one_path_and_scripts_come_last(minimal_bom):
    bom = minimal_bom | {"llmApiCalls": [call(file="scripts/audit.py", provider="Groq"), call(line=3), call(line=9), call(line=12)]}
    flows = build(bom)["flows"]
    assert [(f["file"], len(f["at"])) for f in flows] == [("app/chat.py", 3), ("scripts/audit.py", 1)]
    assert "Groq" not in headline(bom) + also(bom)


def test_unknown_company_is_in_words(minimal_bom):
    from aibom.report import describe
    action = {"level": "review", "kind": "user_content", "origins": ["typed"], "proven": True, "linked": True, "from": "a.py:1",
              "providers": ["unknown provider"], "where": "a.py:2"}
    assert describe(action, "pt").title.endswith("um fornecedor não identificado") and "unidentified" in describe(action, "en").title


def test_the_only_company_of_the_project_is_named_as_likely(minimal_bom):
    unknown = {"type": "ai_service", "provider": "unknown provider", "providerCountry": None, "detectedIn": ["app/chat.py:3"]}
    bom = minimal_bom | {"llmApiCalls": [call(provider="unknown provider", providerCountry=None, likelyProvider="Groq")], "elements": [
        unknown, unknown | {"provider": "Groq", "providerCountry": "US"}]}
    assert "probably sends what people type to Groq, a US company." in headline(bom) and also(bom) == ""
    local = minimal_bom | {"llmApiCalls": [call(provider="unknown provider", providerCountry=None, likelyProvider="local model")]}
    assert "an AI that was not identified" in headline(local)          # not certain that the data stays


def test_local_model_is_no_reassurance_when_there_are_signs_of_another(minimal_bom):
    bom = minimal_bom | {"llmApiCalls": [call(provider="local model", providerCountry=None, content="fixed", userContent=[])]}
    assert headline(bom).endswith("uses a local model. Nothing was found that goes to an AI provider.")
    assert headline(bom | {"aiNotAnalyzed": ["agent.ts"]}).endswith("signs of another AI in agent.ts. Who receives that data is unknown.")


def test_calls_in_tests_are_left_out(minimal_bom):
    assert build(minimal_bom | {"llmApiCalls": [call(file="tests/test_chat.py")]})["flows"] == []


def test_flaws_that_were_not_checked_are_not_zero(minimal_bom):
    bom = minimal_bom | {"elements": [{"SPDXID": "SPDXRef-Dep-1", "name": "p", "versionInfo": "1", "vulnerabilitiesChecked": False}],
                         "summary": minimal_bom["summary"] | {"totalDependencies": 1}}
    from aibom.compliance.verdict import evaluate
    row = next(r for r in evaluate(bom).rows if r.label == "Vulnerabilities")
    assert build(bom)["flawsUnchecked"] == (row.status == "unverified")


@pytest.fixture
def project(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "chat.py").write_text('text = input()\nkey = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"\nclient.create(text)\n')
    return tmp_path


def test_code_is_shown_without_keys(minimal_bom, project):
    bom = minimal_bom | {"llmApiCalls": [call()], "createdAt": "2999-01-01T00:00:00Z"}
    page = render(bom, "pt", project)
    assert "client.create(text)" in page and "sk-proj-abc" not in page
    assert [mark for _, _, mark in build(bom, "pt", project)["flows"][0]["code"][0]["lines"]] == ["in", "", "out"]
    assert "client.create(text)" not in render(bom, "pt")


def test_code_changed_after_the_scan_or_outside_the_project_is_not_shown(minimal_bom, project):
    old = minimal_bom | {"llmApiCalls": [call()], "createdAt": "2001-01-01T00:00:00Z"}
    assert build(old, "pt", project)["flows"][0]["code"] == []
    (project / "secret.py").write_text("a\nb\nc\n")
    outside = minimal_bom | {"llmApiCalls": [call(file="../secret.py", userContent=[])], "createdAt": "2999-01-01T00:00:00Z"}
    assert build(outside, "pt", project / "app")["flows"][0]["code"] == []


def test_names_from_the_project_cannot_run_and_nothing_is_loaded_from_outside(minimal_bom):
    evil = "</script><script>alert(1)</script>"
    page = render(minimal_bom | {"name": evil, "llmApiCalls": [call(file=evil + ".py", provider=evil)]})
    assert page.count("<script") == 1 and page.count("</script>") == 1
    assert "default-src 'none'" in page and "%%" not in page
    assert not re.search(r"""(?:src|href)=["']?https?:|url\(["']?https?:|@import|fetch\(|XMLHttpRequest|WebSocket|sendBeacon""", page)


def test_a_command_with_strange_characters_is_not_offered(minimal_bom):
    bom = minimal_bom | {"firstActions": [{"level": "act", "kind": "upgrade", "package": "p", "versions": ["1"], "direct": True, "to": "2", "flaws": 1,
                                           "critical": 1, "exploited": 0, "files": [], "bigJump": False, "summary": "", "command": "pip install p; rm -rf ~"}]}
    assert build(bom)["text"]["en"]["actions"][0]["command"] == ""


def test_countries_have_a_flag_and_a_name():
    flags = json.loads((PANEL / "assets" / "flags.json").read_text(encoding="utf-8"))
    assert set(_COUNTRY.values()) <= set(flags)
    brands = json.loads((PANEL / "assets" / "brands.json").read_text(encoding="utf-8"))
    assert set(brands) <= {*_COUNTRY, "302.AI"} and not re.search(r"<script|\son\w+=|https?:", json.dumps(brands) + json.dumps(flags))


def test_command(minimal_bom, tmp_path):
    bom, out = tmp_path / "bom.json", tmp_path / "page.html"
    bom.write_text(json.dumps(minimal_bom))
    result = CliRunner().invoke(main, ["dashboard", str(bom), "-o", str(out), "--no-browser", "--lang", "pt"])
    assert result.exit_code == 0, result.output
    assert '"lang":"pt"' in out.read_text(encoding="utf-8") and "--share" in result.output


def test_the_sentence_reads_well(minimal_bom):
    both = [{"kind": k, "where": "a.py:1", "proven": True} for k in ("file", "typed", "message")]
    field = {"field": "age", "category": "birth", "label": "age", "sensitive": False, "source": "", "seenAt": ""}
    bom = minimal_bom | {"name": "AI-BOM: demo v0.0.0", "llmApiCalls": [call(content="personal", personalFields=[field], userContent=both)]}
    assert headline(bom, "pt") == "O demo envia o que as pessoas escrevem e os arquivos, incluindo idade, para a OpenAI, empresa dos Estados Unidos."
    assert headline(bom) == "demo sends what people write and the files, including age, to OpenAI, a US company."


def test_a_company_chosen_in_the_settings(minimal_bom):
    named = [call(provider=p, file=f"{p}.py", content="undetermined", userContent=[]) for p in ("OpenAI", "Groq")]
    bom = minimal_bom | {"name": "AI-BOM: demo v0.0.0", "llmApiCalls": [call(provider="unknown provider", providerCountry=None), *named]}
    assert headline(bom) == "demo sends what people type to an AI that depends on the settings: OpenAI or Groq." and also(bom) == ""
    more = bom | {"llmApiCalls": bom["llmApiCalls"] + [call(provider=p, file=f"{p}.py", content="undetermined", userContent=[]) for p in ("xAI", "Cohere")]}
    assert headline(more, "pt").endswith("para uma IA que depende da configuração: OpenAI, Groq, xAI e mais 1.")


def test_a_clinic_that_answered_that_people_send_personal_data(minimal_bom):
    from aibom.output import count_user_content_as_personal
    bom = minimal_bom | {"name": "AI-BOM: demo v0.0.0", "llmApiCalls": [call(personalFields=[], userContent=[{"kind": "voice", "where": "a.py:1", "proven": True}])]}
    count_user_content_as_personal(bom)
    page = build(bom)
    assert headline(bom, "pt") == "O demo envia a voz para a OpenAI, empresa dos Estados Unidos." and page["answered"]


def test_models_with_the_company_that_runs_them(minimal_bom):
    def model(name, **more):
        return {"type": "ai_model", "name": name, "usage": "used", "writtenAt": "a.py:1"} | more
    bom = minimal_bom | {"llmApiCalls": [call(provider="Groq", model="whisper-large-v3"), call(provider="OpenAI")], "elements": [
        model("gpt-4o", usage="option"), model("whisper-large-v3"), model("claude-sonnet-5"), model("org/bert-base", modelSource="huggingface")]}
    data = build(bom, "en")
    names = [p["name"] for p in data["providers"]]
    found = {m["name"]: (m["used"], None if m["provider"] is None else names[m["provider"]], m["source"]) for m in data["models"]}
    assert found == {"whisper-large-v3": (True, "Groq", ""), "gpt-4o": (False, "OpenAI", ""),
                     "claude-sonnet-5": (True, None, ""),               # Anthropic is not in the project: nobody says who runs it
                     "org/bert-base": (True, None, "hub")}
    assert data["text"]["en"]["models"] == []


def test_flaws_of_each_package(minimal_bom):
    bom = minimal_bom | {"elements": [{"SPDXID": "SPDXRef-Dep-next", "name": "npm:next", "versionInfo": "15.0.0"}], "cvesByPackage": {"npm:next==15.0.0": [
        {"vulnId": "GHSA-aaaa-bbbb-cccc", "cveId": "CVE-2026-2", "severity": "HIGH", "cvssScore": 8.1, "summary": "one", "fixVersions": ["15.5.28"]},
        {"vulnId": 'x" onclick="', "severity": "CRITICAL", "summary": "two"}]}}
    package, = build(bom, "en")["packages"]
    assert package[2] == [1, 1, 0, 0] and package[5] == [
        ['x" onclick="', "", 0, None, False, "two", []], ["CVE-2026-2", "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc", 1, 8.1, False, "one", ["15.5.28"]]]
