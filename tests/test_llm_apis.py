"""Tests for LLM API detection. The scanned snippets are parsed, never run."""
import json

import pytest

from aibom.compliance.verdict import evaluate
from aibom.scanner.llm_apis import scan_llm_apis
from aibom.scanner.personal_data import scan_personal_data

OPENAI = "from openai import OpenAI\nclient = OpenAI()\n"
SEND = "client.chat.completions.create(model='gpt-4o', messages=[{'role': 'user', 'content': %s}])\n"


def scan(tmp_path, issues=None, **files):
    for name, text in files.items():
        name = name.replace("__", "/")
        path = tmp_path / (name if "." in name else f"{name}.py")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return scan_llm_apis(str(tmp_path), scan_personal_data(str(tmp_path)), issues)


def content(tmp_path, expression, before=""):
    call, = scan(tmp_path, app=OPENAI + before + SEND % expression)
    return call.content, [f.name for f in call.fields]


@pytest.mark.parametrize("expression,field", [
    ("cpf", "cpf"), ("cliente['cpf']", "cpf"), ("cliente.get('cpf', '')", "cpf"),
    ("paciente.diagnostico", "diagnostico"), ("f'Dados: {row[\"email\"]}'", "email"),
    ("'Dados: ' + str(user.email)", "email"), ("'{}'.format(user.email)", "email"),
    ("json.dumps({'cpf': x})", "cpf"), ("texto_prontuarios", "texto_prontuarios"),
    ("state['raw_resumes'][-1]['content']", "raw_resumes"),
    ("' '.join(p.email for p in pacientes)", "email"),
])
def test_personal_data_in_the_call(tmp_path, expression, field):
    assert content(tmp_path, expression) == ("personal", [field])


@pytest.mark.parametrize("expression", [
    "pergunta", "input()", "buscar(x)", "cid", "fixture_zip", "RACE", "INVITE_EMAIL", "cliente",
    "phone_prompt",
])
def test_undetermined_content(tmp_path, expression):
    assert content(tmp_path, expression) == ("undetermined", [])


def test_fixed_content(tmp_path):
    assert content(tmp_path, "tema", "tema = 'o mar'\n") == ("fixed", [])


def test_follows_assignments_and_appends(tmp_path):
    before = "partes = []\nfor c in clientes:\n    linha = f'{c.cpf}'\n    partes.append(linha)\n"
    assert content(tmp_path, "'\\n'.join(partes)", before) == ("personal", ["cpf"])


def test_file_columns_reach_the_call(tmp_path):
    (tmp_path / "clientes.csv").write_text("nome,cpf,valor\n")
    call, = scan(tmp_path, app=OPENAI + "import pandas as pd\ndf = pd.read_csv('clientes.csv')\n"
                 + SEND % "df.to_string()")
    assert {(f.name, f.source) for f in call.fields} == {
        ("cpf", "clientes.csv"), ("nome", "clientes.csv")}


def test_masking_is_reported_but_not_trusted(tmp_path):
    call, = scan(tmp_path, app=OPENAI + SEND % "anonimizar(cliente['cpf'])")
    assert call.masked and call.content == "undetermined"


def test_tool_schemas_are_not_data(tmp_path):
    call, = scan(tmp_path, app=OPENAI + "client.responses.create(model='gpt-4o', input='oi', "
                 "tools=[{'properties': {'cpf': cpf}}])\n")
    assert call.content == "fixed"


def test_wrapper_function_in_another_file(tmp_path):
    calls = scan(
        tmp_path,
        app__llm=OPENAI + "def ask(prompt):\n    return send(prompt)\ndef send(text):\n    return " + SEND % "text",
        main="from app.llm import ask\nask('oi')\nask(f'{c.cpf}')\n")
    assert [(c.file, c.line, c.content) for c in calls] == [
        ("app/llm.py", 6, "undetermined"), ("main.py", 3, "personal")]


def test_client_kept_on_self(tmp_path):
    call, = scan(tmp_path, app=(
        "import anthropic\nclass Bot:\n    def __init__(self):\n"
        "        self.c = anthropic.Anthropic()\n    def run(self, paciente):\n"
        "        self.c.messages.create(model='claude-3-5-sonnet-latest', messages=[paciente.cpf])\n"))
    assert (call.provider, call.country, call.floating_alias) == ("Anthropic", "US", True)
    assert call.content == "personal"


@pytest.mark.parametrize("code,provider,country", [
    ("import litellm\nlitellm.completion(model='gemini/gemini-pro', messages=[x])", "Google", "US"),
    ("from openai import OpenAI\nOpenAI(base_url='https://chat.maritaca.ai/api')"
     ".chat.completions.create(messages=[x])", "Maritaca AI", "BR"),
    ("from openai import OpenAI\nOpenAI(base_url='http://localhost:8000/v1')"
     ".chat.completions.create(messages=[x])", "local model", None),
    ("from openai import OpenAI\nOpenAI(base_url=URL).chat.completions.create(messages=[x])",
     "unknown provider", None),
    ("import requests\nrequests.post('https://api.deepseek.com/v1', json={'q': x})", "DeepSeek", "CN"),
    ("from langchain_mistralai import ChatMistralAI\nc = prompt | ChatMistralAI()\nc.invoke(x)",
     "Mistral AI", "FR"),
    ("from google import genai\ngenai.Client().models.generate_content(contents=x)", "Google", "US"),
    ("import boto3\ndef f(c, x):\n    c.converse(messages=[x])", "AWS (Bedrock)", "US"),
    ("def f(client, x):\n    client.messages.create(model='m', messages=[x])", "unknown provider", None),
])
def test_providers(tmp_path, code, provider, country):
    call, = scan(tmp_path, app=code)
    assert (call.provider, call.country) == (provider, country)


def test_bedrock_region(tmp_path):
    call, = scan(tmp_path, app=(
        "import boto3\nb = boto3.client('bedrock-runtime', region_name='sa-east-1')\n"
        "b.converse(modelId='amazon.nova-pro-v1:0', messages=m)\n"))
    assert (call.provider, call.region) == ("AWS (Bedrock)", "sa-east-1")


@pytest.mark.parametrize("code", [
    "import requests\nrequests.post('https://example.com', json=cpf)",
    "from openai import OpenAI\nOpenAI().vector_stores.create(name='x')",
    "from twilio.rest import Client\nClient(a, b).messages.create(to=phone, body=f'{nome} {cpf}')",
    "def sms(client, phone):\n    client.messages.create(to=phone, from_=N, body='oi')",
    "db.users.create(cpf=cpf)", "import subprocess\nsubprocess.run(cpf)",
    "x = 'client.messages.create(cpf)'",
])
def test_other_calls_are_ignored(tmp_path, code):
    assert scan(tmp_path, app=code) == []


def test_notebook_with_magics(tmp_path):
    cells = [["%pip install openai\n"], ["%%bash\n", "ls | wc\n"], [OPENAI, SEND % "cpf"]]
    nb = json.dumps({"cells": [{"cell_type": "code", "source": c} for c in cells]})
    call, = scan(tmp_path, **{"a.ipynb": nb})
    assert call.content == "personal"


def test_what_was_not_analyzed_is_reported(tmp_path):
    issues = []
    scan(tmp_path, issues, **{
        "a.ts": "import OpenAI from 'openai'", "bad": "import openai\ndef (",
        "dynamic": "import anthropic\ngetattr(anthropic, n)()"})
    text = " ".join(issues)
    assert "a.ts" in text and "bad.py" in text and "dynamic.py" in text


@pytest.mark.parametrize("provider,content,overall", [
    ("OpenAI", "personal", "NEEDS ATTENTION"), ("OpenAI", "undetermined", "NOT VERIFIED"),
    ("OpenAI", "fixed", "COMPLIANT"), ("local model", "personal", "COMPLIANT"),
])
def test_verdict(minimal_bom, provider, content, overall):
    fields = [{"field": "cpf", "sensitive": False}] if content == "personal" else []
    minimal_bom["llmApiCalls"] = [
        {"provider": provider, "content": content, "personalFields": fields}]
    assert evaluate(minimal_bom).overall == overall


BOT = OPENAI + "class Bot:\n    def ask(self, p):\n        return " + SEND % "p"


@pytest.mark.parametrize("files", [
    {"app": BOT + "bot = Bot()\nbot.ask(c.cpf)\n"},
    {"llm": BOT, "app": "from llm import Bot\nBot().ask(c.cpf)\n"},
    {"app": OPENAI + "def montar(c):\n    return f'{c.cpf}'\n" + SEND % "montar(x)"},
    {"app": OPENAI + "def juntar(a):\n    return 'x' + a\n" + SEND % "juntar(c.cpf)"},
    {"app": OPENAI + "rows = db.execute('SELECT nome, c.cpf FROM clientes c')\n" + SEND % "str(rows)"},
])
def test_personal_data_through_project_code(tmp_path, files):
    assert "personal" in {c.content for c in scan(tmp_path, **files)}


@pytest.mark.parametrize("before,expression", [
    ("import sqlite3\nrows = sqlite3.connect('a.db').execute('select * from t').fetchall()\n", "str(rows)"),
    ("import requests\nr = requests.get('https://example.com/api').json()\n", "json.dumps(r)"),
    ("def carregar():\n    return db.all()\n", "carregar()"),
    ("x = client.responses.create(model='gpt-4o', input='oi')\n", "x.output_text"),
])
def test_data_read_at_run_time_is_never_fixed(tmp_path, before, expression):
    assert scan(tmp_path, app=OPENAI + before + SEND % expression)[-1].content == "undetermined"


def test_chain_with_retriever_is_never_fixed(tmp_path):
    call, = scan(tmp_path, app=(
        "from langchain_openai import ChatOpenAI\nretriever = store.as_retriever()\n"
        "chain = {'context': retriever} | ChatPromptTemplate.from_template('x') | ChatOpenAI()\n"
        "chain.invoke('oi')\n"))
    assert call.content == "undetermined"


def test_same_method_name_in_two_classes(tmp_path):
    calls = scan(tmp_path, app=BOT + "class Log:\n    def ask(self, p):\n        print(p)\nLog().ask(c.cpf)\n")
    assert [c.content for c in calls] == ["undetermined"]


@pytest.mark.parametrize("before,expression", [
    ("", "json.dumps({'type': 'object', 'properties': {'email': {'type': 'string'}}})"),
    ("def normalize_phone(x):\n    return x\n", "run(normalize_phone)"),
    ("class EmailRecommendation:\n    pass\n", "parser(EmailRecommendation)"),
    ("import os\nx = os.environ.get('CLIENT_ID')\n", "x"),
    ("import os\n", "os.environ['USER_ID']"),
    ("", "json.dumps({'ssn': ['social security'], 'email': ('e-mail', 'mail')})"),
    ("", "db.buscar(user_id)"), ("", "'maior' if idade >= 18 else 'menor'"),
    ("", "df[df['idade'] > 30].valor"), ("", "r['age_bucket']"), ("", "whatsapp_token"),
    ("", "m.whatsapp_time"), ("", "vaga.job_title"), ("", "self._client"), ("", "row['User']"), ("", "tabela['surgery_pct']"),
    ("", "tools['send_email']"), ("", "m.user_msg_3_id"), ("", "open('email-prompt.txt').read()"),
    ("", "build('Example: SELECT cpf FROM t')"),
])
def test_names_that_are_not_data(tmp_path, before, expression):
    assert scan(tmp_path, app=OPENAI + before + SEND % expression)[-1].fields == []


def test_finding_says_where_the_field_appears(tmp_path):
    call, = scan(tmp_path, app=OPENAI + "texto = f'{c.cpf}'\n" + SEND % "texto")
    assert (call.line, call.fields[0].seen_at) == (4, "app.py:3")


def test_address_counts_only_with_other_personal_data(tmp_path):
    hotel, cliente = scan(tmp_path, app=OPENAI + SEND % "hotel['address']"
                          + SEND % "f'{c.email} {c.address} {c.endereco}'")
    assert hotel.content == "undetermined"
    assert {f.name for f in cliente.fields} == {"email", "endereco"}
