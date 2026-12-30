"""A call that was not seen must not turn into "there is no personal data"."""
from aibom.compliance.verdict import evaluate
from aibom.scanner.llm_apis import scan_llm_apis

LIST_AND_SEND = '''
import json, urllib.request
BASE = "https://generativelanguage.googleapis.com/v1beta/models"
def models(key):
    return urllib.request.urlopen(urllib.request.Request(f"{BASE}?key={key}", headers={"a": "b"}))
def generate(prompt, key):
    for m in ("a", "b"):
        url = f"{BASE}/{m}:generateContent?key={key}"
        urllib.request.urlopen(urllib.request.Request(url, data=json.dumps({"text": prompt}).encode(), method="POST"))
    url = f"{BASE}/last:generateContent"
    urllib.request.urlopen(urllib.request.Request(url, data=json.dumps({"text": prompt}).encode(), method="POST"))
'''


def test_address_given_in_two_places(tmp_path):
    (tmp_path / "client.py").write_text(LIST_AND_SEND)
    calls = scan_llm_apis(str(tmp_path), [])
    assert [(c.provider, c.content) for c in calls] == [("Google", "undetermined")] * 2      # the list of models sends nothing


def test_only_fixed_text_in_a_project_that_talks_to_people(tmp_path):
    (tmp_path / "ping.py").write_text('import openai\nopenai.OpenAI().chat.completions.create(model="gpt-4o", messages=[{"content": "ping"}])\n')
    assert scan_llm_apis(str(tmp_path), [])[0].content == "fixed"
    (tmp_path / "ui.py").write_text('import streamlit as st\nquestion = st.chat_input("Ask")\nother_way(question)\n')
    call = scan_llm_apis(str(tmp_path), [])[0]
    assert call.content == "user_content" and not call.origins[0].linked


def test_model_on_the_same_machine(tmp_path):
    (tmp_path / "a.py").write_text('import httpx\nURL = "http://localhost:11434/api/generate"\ndef ask(email):\n    httpx.post(URL, json={"prompt": email["body"]})\n')
    assert [c.provider for c in scan_llm_apis(str(tmp_path), [])] == ["local model"]


def test_openai_library_with_an_address_from_a_setting(tmp_path):
    code = 'from openai import OpenAI\ndef make(cfg):\n    return OpenAI({})\ndef send(client, text):\n    client.chat.completions.create(model="m", messages=[text])\n'
    for given, provider in (("", "OpenAI"), ('base_url=cfg["url"]', "unknown provider"), ('base_url="https://api.groq.com/openai/v1"', "Groq")):
        (tmp_path / "a.py").write_text(code.format(given))
        assert [c.provider for c in scan_llm_apis(str(tmp_path), [])] == [provider]


def test_documents_of_a_search_are_not_id_numbers(tmp_path):
    (tmp_path / "a.py").write_text('import openai\ndocumentos = load()\nopenai.OpenAI().chat.completions.create(model="m", messages=[{"content": documentos}])\n')
    assert scan_llm_apis(str(tmp_path), [])[0].fields == []


def test_verdict_says_what_was_seen(minimal_bom):
    row = evaluate(minimal_bom | {"llmApiCalls": [{"provider": "OpenAI", "content": "fixed", "personalFields": []}]}).rows[-1]
    assert row.text == "Only fixed text in the calls that were found"
