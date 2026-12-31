"""The model of each call to an AI: found, one of several, set outside the code, or missing and said so."""
from types import SimpleNamespace

from aibom.report import calls_line
from aibom.scanner.llm_apis import scan_llm_apis
from aibom.scanner.model_search import models_of_calls, search


def answers(tmp_path, unread=None, **files):
    for name, text in files.items():
        (tmp_path / name.replace("__", ".")).write_text(text)
    calls = scan_llm_apis(str(tmp_path))
    return [(a.state, a.models or a.setting) for a in models_of_calls(search(str(tmp_path)), calls, unread or {})]


CALL = "import os\nfrom openai import OpenAI\nclient = OpenAI()\n{0}\ndef ask(q):\n    return client.chat.completions.create(model={1}, messages=[{{'role': 'user', 'content': q}}])\n"


def test_through_a_constant(tmp_path):
    assert answers(tmp_path, a__py=CALL.format('MODEL = "gpt-4o-mini"', "MODEL")) == [("named", ["gpt-4o-mini"])]


def test_from_a_setting_with_a_default(tmp_path):
    assert answers(tmp_path, a__py=CALL.format('MODEL = os.getenv("CHAT_MODEL", "gpt-4o-mini")', "MODEL")) == [("named", ["gpt-4o-mini"])]


def test_set_outside_the_code(tmp_path):
    assert answers(tmp_path, a__py=CALL.format('MODEL = os.environ["CHAT_MODEL"]', "MODEL")) == [("setting", "CHAT_MODEL")]


def test_one_of_several(tmp_path):
    assert answers(tmp_path, a__py=CALL.format('MODELS = {"a": "gpt-4o", "b": "gpt-4o-mini"}\nMODEL = MODELS[os.environ["PLAN"]]', "MODEL")) == [("choice", ["gpt-4o", "gpt-4o-mini"])]


def test_no_answer_is_said(tmp_path):
    assert answers(tmp_path, a__py=CALL.format("", "q.model")) == [("unknown", "")]


def test_a_model_of_another_company_is_not_the_answer(tmp_path):
    assert answers(tmp_path, a__py=CALL.format("", "q.model"), b__py='EMBED_MODEL = "gemini-embedding-001"\n') == [("unknown", "")]


def test_any_language(tmp_path):
    go = 'r := openai.ChatCompletionRequest{\n  Model: "gpt-4o-mini",\n}\nclient.CreateChatCompletion(ctx, r)\n'
    (tmp_path / "a.go").write_text(go)
    found = search(str(tmp_path))
    assert [(a.state, a.models, a.line) for a in models_of_calls(found, [], {"a.go": go})] == [("likely", ["gpt-4o-mini"], 4)]
    assert models_of_calls(found, [], {"c.go": "// It speaks to /chat/completions"}) == []
    assert models_of_calls(found, [], {"b.go": 'import "github.com/sashabaranov/go-openai"'}) == []          # importing is not calling


def test_what_the_call_says_itself(tmp_path):
    call = SimpleNamespace(file="a.py", line=1, provider="OpenAI", model="gpt-4o")
    assert models_of_calls(search(str(tmp_path)), [call], {})[0].models == ["gpt-4o"]


def test_line_of_the_report():
    calls = [{"state": "named"}, {"state": "likely"}, {"state": "choice"}, {"state": "setting", "file": "a.py", "line": 9, "setting": "CHAT_MODEL"}, {"state": "unknown", "file": "b.py", "line": 3}]
    assert calls_line(calls, "pt") == "1 de 5 com o modelo confirmado · 1 com o modelo provável · 1 entre vários modelos · sem resposta em a.py:9 (CHAT_MODEL) (+1)"
    assert calls_line(calls[:1], "en") == "1 of 1 with the model confirmed"


def test_a_function_that_leads_to_a_call_is_not_one_more(tmp_path):
    code = CALL.format('MODEL = "gpt-4o-mini"', "MODEL") + "\nprint(ask(input()))\n"
    assert answers(tmp_path, a__py=code) == [("named", ["gpt-4o-mini"])]
    js = """import OpenAI from "openai";
const client = new OpenAI();
async function ask(q) { return client.chat.completions.create({model: "gpt-4o-mini", messages: [{role: "user", content: q}]}); }
export async function POST(req) { const body = await req.json(); return ask(body.message); }
"""
    (tmp_path / "a.py").unlink()
    assert answers(tmp_path, a__js=js) == [("named", ["gpt-4o-mini"])]
