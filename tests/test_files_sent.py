"""Files that reach an AI by a search index, or inside a picture."""
from aibom.scanner.llm_apis import scan_llm_apis

_CHAT = "import streamlit as st\nfrom openai import OpenAI\nq = st.chat_input('?')\nOpenAI().chat.completions.create(model='m', messages=[{'content': q}])\n"
_INDEX = "splitter = RecursiveCharacterTextSplitter()\nstore = Chroma.from_documents(splitter.split(f), embeddings)\nstore.similarity_search(q)\n"


def kinds(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / f"{name}.py").write_text(text)
    return {(c.provider, o.kind, o.proven) for c in scan_llm_apis(str(tmp_path), []) for o in c.origins}


def test_document_that_is_searched(tmp_path):
    found = kinds(tmp_path, app=_CHAT, index="import streamlit as st\nf = st.file_uploader('x')\n" + _INDEX)
    assert found == {("OpenAI", "typed", True), ("OpenAI", "file", False)}                    # likely, and never certain


def test_index_without_upload_and_upload_without_index(tmp_path):
    assert kinds(tmp_path, app=_CHAT, index=_INDEX) == {("OpenAI", "typed", True)}
    assert kinds(tmp_path, app=_CHAT, index="import streamlit as st\nst.file_uploader('photo of the shop')\n") == {("OpenAI", "typed", True)}


def test_picture_in_the_request(tmp_path):
    ask = ("from google import genai\nfrom PIL import Image\nasync def ask(chat, text, image):\n    return await chat.send_message([text, image])\n"
           "async def on_photo(message, chat):\n    f = message.photo[-1]\n    await ask(chat, message.caption, PIL.Image.open(f))\n")
    assert ("Google", "file", False) in kinds(tmp_path, bot=ask) or ("Google", "file", True) in kinds(tmp_path, bot=ask)


def test_picture_for_a_model_of_the_project(tmp_path):
    code = ("import streamlit as st\nimport torch\nimport google.generativeai as genai\n"
            "def advice(label):\n    return genai.GenerativeModel('gemini').generate_content(f'explain {label}')\n"
            "def page():\n    f = st.file_uploader('photo')\n    label = net(f)\n    advice(label)\n")
    assert not any(kind == "file" for _, kind, _ in kinds(tmp_path, app=code))


def test_picture_given_in_the_chat_box(tmp_path):
    code = ("import streamlit as st\nfrom google import genai\nfrom google.genai import types\nchat = genai.Client().chats.create(model='g')\n"
            "p = st.chat_input('?', accept_file=True)\nchat.send_message([types.Part.from_bytes(data=p.files[0].getvalue(), mime_type='x'), p.text])\n")
    assert {kind for _, kind, _ in kinds(tmp_path, app=code)} == {"typed", "file"}
