"""A call that was not seen must not turn into "there is no personal data"."""
import pytest

from aibom.compliance.verdict import evaluate
from aibom.scanner.llm_apis import name_likely_providers, personal_name, scan_llm_apis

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


def scan(tmp_path, **files):
    for name, code in files.items():
        (tmp_path / f"{name}.py").write_text(code)
    uses = []
    calls = scan_llm_apis(str(tmp_path), [], sdk_uses=uses)
    name_likely_providers(calls, uses)
    return calls


SEND = "def send(client, text):\n    client.chat.completions.create(model='m', messages=[text])\n"


def test_only_company_of_the_project_is_the_likely_one(tmp_path):
    call = scan(tmp_path, a=SEND, b="from groq import Groq\nclient = Groq()\n")[0]
    assert (call.provider, call.likely) == ("unknown provider", "Groq")
    call = scan(tmp_path, c="from cohere import Client\nother = Client()\n")[0]
    assert call.likely is None                       # two companies: no guess


def test_openai_library_with_hidden_options(tmp_path):
    call = scan(tmp_path, a="from openai import OpenAI\ndef ask(text, **options):\n    OpenAI(**options).chat.completions.create(model='m', messages=[text])\n")[0]
    assert call.provider == "unknown provider"


def test_address_of_somebody_else_is_not_the_likely_company(tmp_path):
    code = "import requests\ndef ask(text):\n    requests.post('https://llm.example.org/v1/chat/completions', json={'messages': [text]})\n"
    call = scan(tmp_path, a=code, b="from groq import Groq\nclient = Groq()\n")[0]
    assert call.host == "llm.example.org" and call.likely is None


def test_file_of_a_local_model_is_not_the_likely_company(tmp_path):
    calls = scan(tmp_path, llama_cpp_client=SEND, b="from groq import Groq\nclient = Groq()\n")
    assert [c.likely for c in calls] == [None]


def test_call_given_to_a_thread(tmp_path):
    code = ("import asyncio\nfrom google import genai\nclient = genai.Client()\n"
            "async def ask(text):\n    await asyncio.to_thread(client.models.generate_content, model='gemini-2.0-flash', contents=text)\n")
    assert [(c.provider, c.content) for c in scan(tmp_path, a=code)] == [("Google", "undetermined")]


@pytest.mark.parametrize("name,personal", [("HealthController", False), ("health_check", False), ("brandDNA", False), ("patient_dna", True)])
def test_names_that_only_look_personal(name, personal):
    assert bool(personal_name(name)) == personal


def test_address_from_settings_and_functions(tmp_path):
    settings = "import os\nURL = os.getenv('U', 'http://localhost:11434')\ndef base():\n    return os.getenv('B', 'https://openrouter.ai/api/v1').rstrip('/')\n"
    local = "from settings import URL\ndef ask(text):\n    import ollama as o\n    o.Client(host=URL).chat(model='m', messages=[text])\n"
    router = "import requests\nfrom settings import base\ndef ask(text):\n    requests.post(f'{base()}/chat/completions', json={'messages': [text]})\n"
    assert {c.provider for c in scan(tmp_path, settings=settings, a=local, b=router)} == {"local model", "OpenRouter"}


def test_agents(tmp_path):
    sdk = "from claude_agent_sdk import ClaudeSDKClient\nasync def ask(text, options):\n    client = ClaudeSDKClient(options=options)\n    await client.query(text)\n"
    crew = ("import streamlit as st\nfrom crewai import Agent, Crew, LLM, Task\ncode = st.file_uploader('Code')\nllm = LLM(model='gemini/gemini-2.0-flash')\n"
            "reader = Agent(role='r', llm=llm)\nteam = Crew(agents=[reader], tasks=[Task(description=f'Read {code}', agent=reader)])\nteam.kickoff()\n")
    calls = {c.provider: c.content for c in scan(tmp_path, a=sdk, b=crew)}
    assert calls["Anthropic"] == "undetermined" and calls["Google"] != "fixed"


def test_verdict_says_what_was_seen(minimal_bom):
    row = evaluate(minimal_bom | {"llmApiCalls": [{"provider": "OpenAI", "content": "fixed", "personalFields": []}]}).rows[-1]
    assert row.text == "Only fixed text in the calls that were found"
