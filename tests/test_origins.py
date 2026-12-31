"""What people send, followed from where it comes in to the call that sends it out."""
import json

import pytest
from click.testing import CliRunner

from aibom.cli import main
from aibom.scanner.llm_apis import scan_llm_apis

AI = "import openai\nc = openai.OpenAI()\ndef ask(x):\n    c.chat.completions.create(model='m', messages=[{'content': x}])\n"


def scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return scan_llm_apis(str(tmp_path))


def origins(calls):
    return {(o.kind, o.where, o.proven) for c in calls if c.content == "user_content" for o in c.origins}


@pytest.mark.parametrize("code,kind,line", [
    ("from flask import request\ndef v():\n    ask(request.form['z'])\n", "typed", 3),
    ("def v(request):\n    d = request.POST.get('z')\n    ask(d)\n", "typed", 2),
    ("@app.post('/x')\nasync def v(p: Body, db=Depends(get_db)):\n    ask(p.z)\n", "typed", 3),
    ("@app.post('/x')\nasync def v(request: ChatRequest):\n    ask(request.z)\n", "typed", 3),
    ("@app.post('/x')\nasync def v(f: UploadFile):\n    ask(read(f))\n", "file", 3),
    ("import streamlit as st\nz = st.chat_input('?')\nask(f'Answer: {z}')\n", "typed", 2),
    ("import telebot\n@bot.message_handler()\ndef h(message):\n    ask(message.text)\n", "message", 4),
    ("import discord\nasync def on_message(message):\n    ask(message.content)\n", "message", 3),
    ("async def h(ws):\n    async for m in ws:\n        ask(m)\n", "message", 2),
    ("import email\nask(email.message_from_bytes(b).get_payload())\n", "message", 2),
    ("ask(transcribe_audio(path))\n", "voice", 1),
    ("while True:\n    ask(input('You: '))\n", "typed", 2),
    ("import gradio as gr\ndef reply(z, history):\n    ask(z)\ngr.ChatInterface(reply)\n", "typed", 3),
])
def test_origin_is_followed_to_the_call(tmp_path, code, kind, line):
    calls = scan(tmp_path, {"ai.py": AI, "app.py": "from ai import ask\n" + code})
    assert (kind, f"app.py:{line + 1}", True) in origins(calls)


@pytest.mark.parametrize("code", [
    "@app.post('/x')\nasync def v(user_id: str, limit: int, db=Depends(get_db)):\n    ask(load(user_id, limit, db))\n",
    "def day():\n    while True:\n        d = input('date? ')\n        if ok(d):\n            return d\nask(day())\n",
    "n = input('name of the file: ')\nask(n)\n",
    "while True:\n    ask(int(input('how many? ')))\n",
    "ask(get_transcript(video_id))\n",
    "import sys\nask(sys.stdin.read())\n",
    "from flask import request\ndef hook():\n    e = request.headers['X-GitHub-Event']\n    ask(request.json['body'])\n",
    "pool.submit(work, 1)\ndef work(x):\n    ask(x)\n",
])
def test_what_does_not_come_from_people(tmp_path, code):
    assert origins(scan(tmp_path, {"ai.py": AI, "app.py": "from ai import ask\n" + code})) == set()


def test_connected_but_not_proven(tmp_path):
    calls = scan(tmp_path, {
        "ai.py": AI, "db.py": "def save(x): ...\ndef history(): return rows()\n",
        "app.py": "from ai import ask\nfrom db import save, history\nfrom flask import request\n"
                  "def webhook():\n    save(request.json['z'])\n    answer()\ndef answer():\n    ask(history())\n"})
    assert origins(calls) == {("typed", "app.py:5", False)}


def test_tests_are_not_origins(tmp_path):
    calls = scan(tmp_path, {"ai.py": AI, "tests/test_ai.py": "from ai import ask\ndef test(request):\n    x(request.form)\n    ask(y)\n"})
    assert not origins(calls)


@pytest.mark.parametrize("code,provider", [
    ("from agno.agent import Agent\nfrom agno.models.groq import Groq\na = Agent(model=Groq(id='x'))\na.run(z)\n", "Groq"),
    ("from langchain_openai import ChatOpenAI\nm = {'a': lambda: ChatOpenAI()}\n"
     "bot = ConversationalRetrievalChain.from_llm(m['a'], retriever=r)\nbot({'question': z})\n", "OpenAI"),
    ("import httpx\nhttpx.post(f'{base}/chat/completions', json={'messages': z})\n", "unknown provider"),
    ("from langchain_groq import ChatGroq\ndef get_llm():\n    return ChatGroq()\nget_llm().invoke(z)\n", "Groq"),
])
def test_calls_through_frameworks(tmp_path, code, provider):
    assert provider in {c.provider for c in scan(tmp_path, {"a.py": code})}


def test_local_model_does_not_hide_another(tmp_path):
    code = ("from langchain_ollama import ChatOllama\nfrom langchain_openai import ChatOpenAI\n"
            "def llm(x):\n    if x:\n        return ChatOllama()\n    return ChatOpenAI()\nllm(1).invoke(z)\n")
    assert [c.provider for c in scan(tmp_path, {"a.py": code})] == ["OpenAI"]


@pytest.mark.parametrize("mode,verdict,line", [
    ("review", "REVISAR", "pode conter dado pessoal"), ("personal", "REVISAR", "o que as pessoas digitam"),
    ("ignore", None, "o que as pessoas digitam"), ("typo", "REVISAR", "pode conter dado pessoal"),
])
def test_weight_is_configured_and_always_listed(tmp_path, monkeypatch, mode, verdict, line):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "p").mkdir()
    (tmp_path / "p/app.py").write_text(AI + "from flask import request\nask(request.form['z'])\n")
    (tmp_path / "p/aibom.yaml").write_text(f"user_input: {mode}\n")
    args = ["scan", str(tmp_path / "p"), "--no-hub", "--no-cache", "--no-cve", "--no-pypi", "--lang", "pt"]
    output = CliRunner().invoke(main, [*args, "-o", str(tmp_path / "b.json")]).output
    output = " ".join(output.split())
    assert "OpenAI, empresa dos Estados Unidos" in output and line in output
    assert ("REVISAR" in output) == bool(verdict)
    calls = json.loads((tmp_path / "b.json").read_text())["llmApiCalls"]
    assert ("personal" in {c["content"] for c in calls}) == (mode == "personal")


@pytest.mark.parametrize("code,provider,kind", [
    ("import websockets\n@app.websocket('/x')\nasync def v(websocket: WebSocket):\n"
     "    async with websockets.connect('wss://api.openai.com/v1/realtime') as ai:\n"
     "        async for m in websocket.iter_text():\n            await ai.send(m)\n", "OpenAI", "message"),
    ("import streamlit as st\nfrom langchain.chains import ConversationChain\nfrom langchain.llms import Bedrock\n"
     "chat = ConversationChain(llm=Bedrock())\nz = st.chat_input()\nchat.run(input=z)\n", "AWS (Bedrock)", "typed"),
    ("import openai\npast = []\ndef keep(x):\n    past.append({'role': 'user', 'content': x})\n"
     "def reply():\n    return openai.ChatCompletion.create(model='m', messages=past)\n"
     "import telebot\n@bot.message_handler()\ndef h(message):\n    keep(message.text)\n    reply()\n", "OpenAI", "message"),
])
def test_other_ways_in_and_out(tmp_path, code, provider, kind):
    calls = scan(tmp_path, {"a.py": code})
    assert (provider, kind) in {(c.provider, o.kind) for c in calls for o in c.origins}


@pytest.mark.parametrize("header", ["x_gitlab_token", "x_github_event"])
def test_events_of_a_code_host_are_not_from_users(tmp_path, header):
    code = f"@app.post('/hook')\nasync def h(request: Request, {header}=Header()):\n    d = await request.json()\n    ask(d['z'])\n"
    assert not origins(scan(tmp_path, {"a.py": AI + code}))


@pytest.mark.parametrize("name", ["func_name", "class_name", "max_emails", "maxAgeDays"])
def test_names_in_code_that_are_not_about_people(tmp_path, name):
    assert not [f for c in scan(tmp_path, {"a.py": AI + f"{name} = load()\nask({name})\n"}) for f in c.fields]


def test_a_conversation_whose_path_is_lost(tmp_path, monkeypatch):
    # The two meet through a queue, which the code does not show
    files = {"bot.py": "import telebot\n@bot.message_handler()\ndef h(message):\n    queue.put(message.text)\n",
             "work.py": AI + "while True:\n    ask(queue.get())\n"}
    calls = scan(tmp_path, files)
    assert [(o.kind, o.where, o.proven, o.linked) for c in calls for o in c.origins] == [("message", "bot.py:1", False, False)]
    result = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-cve", "--no-pypi", "--no-hub", "--no-cache", "--lang", "pt",
                                       "-o", str(tmp_path / "b.json")])
    assert "Não vi se uma coisa vai para a outra" in " ".join(result.output.split())


@pytest.mark.parametrize("other", ["x = input('File name: ')\n", "@app.post('/x')\ndef h():\n    save(request.form['color'])\n"])
def test_other_input_is_not_a_conversation(tmp_path, other):
    assert not origins(scan(tmp_path, {"a.py": other, "work.py": AI + "ask(queue.get())\n"}))


def test_an_id_alone_is_not_personal_data_sent(tmp_path):
    assert {c.content for c in scan(tmp_path, {"a.py": AI + "ask(load(user_id=user_id))\n"})} == {"undetermined"}
