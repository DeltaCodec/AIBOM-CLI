"""The models of a project: a name counts when a place that uses a model leads to it."""
import json

import pytest

from aibom.scanner.model_names import find_models, looks_like_model


def found(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return {m.name: m.level for m in find_models(str(root))}


@pytest.mark.parametrize("files,names", [
    ({"a.py": "import whisper\nm = whisper.load_model('base')\n"}, {"whisper-base": "used"}),
    ({"a.py": "def load(size='small'):\n    return WhisperModel(size)\n"}, {}),                       # "size" does not say of what
    ({"a.py": "class C:\n    whisper_model: str = 'small'\nWhisperModel(c.whisper_model)\n"}, {"whisper-small": "used"}),
    ({"a.py": "import os\nEMB = os.getenv('EMB_MODEL', 'all-MiniLM-L6-v2')\ndef f(name=EMB):\n    return SentenceTransformer(name)\n"},
     {"all-MiniLM-L6-v2": "used"}),
    ({"a.py": "PIPES = {'a': (X, 'Tongyi-MAI/Z-Image-Turbo'), 'b': (Y, 'stabilityai/sdxl-turbo')}\nfor cls, model_id in PIPES.values():\n    cls.from_pretrained(model_id)\n"},
     {"Tongyi-MAI/Z-Image-Turbo": "option", "stabilityai/sdxl-turbo": "option"}),
    ({"config.yaml": "chat:\n  model: qwen3:8b\n", "a.py": "import ollama\nollama.chat(model=cfg['chat']['model'])\n"}, {"qwen3:8b": "used"}),
    ({"config.json": '{\n "models": {\n  "gpt": "gpt-4.1-nano"\n }\n}', "a.py": "chosen = get_config('models.gpt')\nChatOpenAI(model=chosen)\n"}, {"gpt-4.1-nano": "used"}),
    ({".env.example": "CHAT_MODEL=deepseek-chat\n", "a.py": "import os\nmodel = os.environ['CHAT_MODEL']\nclient.chat.completions.create(model=model)\n"},
     {"deepseek-chat": "used"}),
    ({"a.py": "e = OpenAIEmbeddings()\n"}, {"text-embedding-ada-002": "used"}),
    ({"a.py": "import subprocess\ndef ask(model='phi4:latest'):\n    subprocess.run(['ollama', 'run', model])\n"}, {"phi4": "used"}),
    ({"a.ts": "import { groq } from '@ai-sdk/groq'\nconst m = { fast: groq('llama-3.3-70b-versatile') }\n"}, {"llama-3.3-70b-versatile": "used"}),
    ({"a.ts": "export class T { readonly defaultModel = 'gpt-4o-mini'\n run() { return this.client.create({ model: this.config.model ?? this.defaultModel }) } }\n"},
     {"gpt-4o-mini": "used"}),
    # names that nothing uses
    ({"a.py": "LIMITS = {'gpt-4': 8192, 'gpt-4o': 128000}\nif model.startswith('gpt-4o'):\n    pass\n"}, {}),
    ({"a.py": "client.create(model=model)\nmodel_help = 'gpt-4o'\n"}, {}),
    ({"tests/test_a.py": "client.create(model='gpt-4o')\n", "docs/a.py": "client.create(model='gpt-4o')\n"}, {}),
    ({"auth.ts": "export const session = { model: 'session', id: 'member' }\n"}, {}),
])
def test_names_that_a_use_leads_to(tmp_path, files, names):
    assert found(tmp_path, files) == names


def test_a_list_of_every_model_is_not_what_the_project_uses(tmp_path):
    many = "".join(f"  'gpt-5-{i}',\n" for i in range(60))
    assert found(tmp_path, {"a.py": f"MODELS = [\n{many}]\nclient.create(model=MODELS[0])\nclient.create(model='gpt-4o')\n"}) == {"gpt-4o": "used"}


@pytest.mark.parametrize("text,yes", [
    ("gpt-4o", True), ("meta-llama/Llama-3.1-8B", True), ("anthropic.claude-3-haiku-20240307-v1:0", True), ("deepseek-chat", True), ("deepseek-response", False),
    ("llama-server", False), ("application/json", False), ("gpt-4o.json", False), ("https://x/gpt-4o", False), ("clip-path", False), ("session", False),
])
def test_what_looks_like_a_model(text, yes):
    assert looks_like_model(text) == yes


def test_scan_says_where_the_model_is(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from aibom.cli import main
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    found(tmp_path / "p", {"a.py": "MODEL = 'gpt-4o'\n\nclient.create(model=MODEL)\n"})
    result = CliRunner().invoke(main, ["scan", str(tmp_path / "p"), "--no-hub", "--no-cache", "--no-cve", "--no-pypi", "--lang", "en", "-o", str(tmp_path / "b.json")])
    model = next(e for e in json.loads((tmp_path / "b.json").read_text())["elements"] if e.get("type") == "ai_model")
    assert (model["name"], model["usage"], model["writtenAt"], model["usedAt"]) == ("gpt-4o", "used", "a.py:1", "a.py:3")
    assert "AI models" in result.output and "gpt-4o" in result.output


@pytest.mark.parametrize("files,name,used_at", [
    ({"a.py": "client.create(model=x)\n", "b/c.py": "DEFAULT = 'gpt-4o'\ndef f(model=DEFAULT):\n    client.create(model=model)\n"}, "gpt-4o", "b/c.py:3"),
    ({"config.js": "module.exports = { GEMINI_MODEL: process.env.GEMINI_MODEL || 'gemini-2.5-flash' }\n", "a.py": "client.create(model=GEMINI_MODEL)\n"},
     "gemini-2.5-flash", ""),                                                    # Python cannot read a value of config.js
    ({"a.py": "STT = 'openai:gpt-4o-mini-transcribe'\nclient.create(model=STT)\n"}, "gpt-4o-mini-transcribe", "a.py:2"),
    ({"app.py": "import json\ncfg = json.load(open('settings.json'))\n", "x/y/settings.json": '{\n "chat_model": "gpt-4o"\n}'}, "gpt-4o", ""),
])
def test_the_evidence_is_a_place_that_can_use_it(tmp_path, files, name, used_at):
    found(tmp_path, files)
    assert [(m.name, m.used_at) for m in find_models(str(tmp_path))] == [(name, used_at)]


def test_a_settings_file_that_the_code_never_names_is_ignored(tmp_path):
    assert found(tmp_path, {"skills/a/b/card.yaml": "- model: Qwen3-30B-A3B\n", "app.py": "client.create(model=model)\n"}) == {}
