"""What the sentence at the top is made of: who receives it, and what is sent."""
import pytest

from aibom.scanner.llm_apis import scan_llm_apis

_ASK = "from openai import OpenAI\ndef ask(x):\n    return OpenAI().chat.completions.create(model='m', messages=[{'content': x}])\n"


def scan(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / name.replace("_ts", ".ts").replace("_py", ".py")).write_text(text)
    return scan_llm_apis(str(tmp_path), [])


def test_health_data_is_also_what_somebody_typed(tmp_path):
    app = _ASK + "from flask import request\ndef check():\n    symptoms = request.get_json().get('symptoms')\n    ask(symptoms)\n"
    [call] = [c for c in scan(tmp_path, app_py=app) if c.content == "personal"]
    assert {f.category for f in call.fields} == {"health"} and {o.kind for o in call.origins} == {"typed"}


@pytest.mark.parametrize("prompt,name,content", [
    ("Write a reply to the following email: ", "email", "user_content"), ("Text: ", "email_body", "user_content"), ("Contact of the customer: ", "email", "personal"),
])
def test_an_email_that_is_a_message(tmp_path, prompt, name, content):
    app = _ASK + f"from flask import request\ndef go():\n    {name} = request.json['{name}']\n    ask(f'{prompt}{{{name}}}')\n"
    assert content in {c.content for c in scan(tmp_path, app_py=app)} and (content == "personal" or "personal" not in {c.content for c in scan(tmp_path)})


def test_company_chosen_by_a_setting(tmp_path):
    app = ("import os\nfrom openai import OpenAI\nfrom groq import Groq\ndef client():\n    if os.getenv('X'):\n        return OpenAI()\n    return Groq()\n"
           "client().chat.completions.create(model='m', messages=[])\n")
    uses = []
    (tmp_path / "a.py").write_text(app)
    [call] = scan_llm_apis(str(tmp_path), [], sdk_uses=uses)
    assert call.provider == "unknown provider" and {u.provider for u in uses} >= {"OpenAI", "Groq"}


def test_window_and_terminal(tmp_path):
    assert {o.kind for c in scan(tmp_path, a_py=_ASK + "import tkinter as tk\nentry = tk.Entry()\ndef go():\n    ask(entry.get())\n") for o in c.origins} == {"typed"}
    assert {o.kind for c in scan(tmp_path, a_py=_ASK + "ask(input('Ingredients: '))\n") for o in c.origins} == {"typed"}
    assert not [o for c in scan(tmp_path, a_py=_ASK + "ask(input('Path of the file: '))\n") for o in c.origins]


def test_clients_of_two_companies_in_a_class(tmp_path):
    code = ("let OpenAI: any;\ntry { OpenAI = require('openai').default; } catch {}\nimport Groq from 'groq-sdk';\nexport class A {\n  private openai: any;\n"
            "  constructor(k: string) { this.openai = new OpenAI({ apiKey: k }); this.groq = new Groq(); }\n"
            "  async a(m: any) { return this.openai.chat.completions.create({ messages: m }); }\n"
            "  async b(m: any) { return this.groq.chat.completions.create({ messages: m }); }\n}\n")
    assert {c.provider for c in scan(tmp_path, a_ts=code)} == {"OpenAI", "Groq"}


def test_address_in_a_settings_file(tmp_path):
    code = "import { GEMINI_CONFIG } from './config';\nexport async function POST(req) {\n  const { text } = await req.json();\n" \
           "  return fetch(GEMINI_CONFIG.getUrl('x'), { method: 'POST', body: JSON.stringify({ contents: [{ parts: [{ text }] }] }) });\n}\n"
    config = "const URLS = { x: 'https://generativelanguage.googleapis.com/v1beta/models/g:generateContent' };\nexport const GEMINI_CONFIG = {\n" \
             "  getUrl: (k) => `${URLS[k]}?key=${process.env.K}`,\n};\n"
    assert [(c.provider, c.content) for c in scan(tmp_path, route_ts=code, config_ts=config)] == [("Google", "user_content")]


def test_a_label_and_an_ai_agent_are_not_people():
    from aibom.scanner.llm_apis import personal_name
    assert personal_name("display_name") is personal_name("agentName") is None and personal_name("patient_name")


def test_audio_to_be_transcribed_is_voice(tmp_path):
    code = ("from fastapi import FastAPI, UploadFile\nfrom groq import Groq\napp = FastAPI()\n@app.post('/x')\nasync def x(audio: UploadFile):\n"
            "    return Groq().audio.transcriptions.create(model='w', file=await audio.read())\n")
    assert [o.kind for c in scan(tmp_path, a_py=code) for o in c.origins] == ["voice"]
