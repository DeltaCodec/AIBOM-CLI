"""AI in n8n workflows, and the clients that come from somewhere else."""
import json

import pytest

from aibom.scanner.llm_apis import scan_llm_apis


def _workflow(*types, **more):
    return json.dumps({"nodes": [{"type": t, "name": t} | more for t in types]}, indent=1)


@pytest.mark.parametrize("types,expected", [
    (["n8n-nodes-base.telegramTrigger", "@n8n/n8n-nodes-langchain.lmChatOpenAi"], [("OpenAI", "user_content")]),
    (["@n8n/n8n-nodes-langchain.chatTrigger", "@n8n/n8n-nodes-langchain.lmChatGoogleGemini", "@n8n/n8n-nodes-langchain.embeddingsOpenAi"],
     [("Google", "user_content"), ("OpenAI", "user_content")]),
    (["n8n-nodes-base.scheduleTrigger", "@n8n/n8n-nodes-langchain.lmChatAnthropic"], [("Anthropic", "undetermined")]),
    (["n8n-nodes-base.webhook", "@n8n/n8n-nodes-langchain.memoryBufferWindow"], []),
])
def test_workflow(tmp_path, types, expected):
    (tmp_path / "flow.json").write_text(_workflow(*types))
    calls = scan_llm_apis(str(tmp_path), [])
    assert sorted((c.provider, c.content) for c in calls) == expected
    assert not any(o.proven for c in calls for o in c.origins)                  # the wires between the boxes were not followed


def test_disabled_box_and_other_json(tmp_path):
    (tmp_path / "flow.json").write_text(_workflow("@n8n/n8n-nodes-langchain.lmChatOpenAi", disabled=True))
    (tmp_path / "other.json").write_text('["n8n-nodes-langchain"]')
    assert scan_llm_apis(str(tmp_path), []) == []


def _call(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return [(c.provider, c.content) for c in scan_llm_apis(str(tmp_path), [])]


def test_openai_agents(tmp_path):
    code = "import streamlit as st\nfrom agents import Agent, Runner\n{}async def go():\n    q = st.chat_input('?')\n    await Runner.run(Agent(name='a'), q)\n"
    assert _call(tmp_path, code.format("")) == [("OpenAI", "user_content")]
    other = "from openai import AsyncOpenAI\nc = AsyncOpenAI(base_url='https://generativelanguage.googleapis.com/v1beta/openai/')\n"
    assert _call(tmp_path, code.format(other)) == [("Google", "user_content")]


def test_agents_of_another_company(tmp_path):
    code = "import streamlit as st\nfrom agents import Agent, AsyncOpenAI, Runner\nurl = 'https://generativelanguage.googleapis.com/v1beta/openai/'\n" \
           "c = AsyncOpenAI(base_url=url)\nRunner.run_sync(Agent(), st.chat_input('?'))\n"
    assert _call(tmp_path, code) == [("Google", "user_content")]
    code = "import streamlit as st\nfrom agents import Agent, Runner\nRunner.run_sync(Agent(model='litellm/anthropic/claude'), st.chat_input('?'))\n"
    assert _call(tmp_path, code) == [("unknown provider", "user_content")]


def test_agents_with_the_client_in_another_file(tmp_path):
    (tmp_path / "setup.py").write_text("from agents import set_default_openai_client\nfrom openai import AsyncOpenAI\n"
                                       "set_default_openai_client(AsyncOpenAI(base_url='https://api.groq.com/openai/v1'))\n")
    assert _call(tmp_path, "import streamlit as st\nfrom agents import Agent, Runner\nRunner.run_sync(Agent(), st.chat_input('?'))\n")[0][0] == "Groq"


def test_a_runner_of_something_else(tmp_path):
    assert _call(tmp_path, "import streamlit as st\nfrom tests_lib import Runner\nRunner.run('a', st.chat_input('?'))\n") == []


def test_gemini_chat_that_comes_as_an_argument(tmp_path):
    assert _call(tmp_path, "import streamlit as st\nfrom google import genai\nasync def ask(chat, text):\n    return await chat.send_message(text)\n"
                           "async def go(chat):\n    await ask(chat, st.chat_input('?'))\n")[0] == ("Google", "user_content")


def test_name_of_a_repository(tmp_path):
    assert ("OpenAI", "personal") not in _call(tmp_path, "import openai\ndef go(repo):\n    n = repo.get('full_name')\n"
                                               "    openai.chat.completions.create(model='x', messages=[n])\n")


def test_openai_edge(tmp_path):
    (tmp_path / "route.ts").write_text("import { Configuration, OpenAIApi } from 'openai-edge';\nconst openai = new OpenAIApi(new Configuration({}));\n"
                                       "export async function POST(req) {\n  const { messages } = await req.json();\n"
                                       "  return openai.createChatCompletion({ model: 'gpt-4', messages });\n}\n")
    assert [(c.provider, c.content) for c in scan_llm_apis(str(tmp_path), [])] == [("OpenAI", "user_content")]
