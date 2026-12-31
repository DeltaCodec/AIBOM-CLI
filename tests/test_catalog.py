"""The search by catalogue: which names are models, and what each line does with them, in any language."""
import pytest

from aibom.scanner import catalog
from aibom.scanner.anywhere import MENTIONED, OPTION, USED, find


@pytest.mark.parametrize("name, how", [
    ("gpt-4o-mini", "listed"), ("openai/gpt-4o-mini", "listed"), ("sentence-transformers/all-MiniLM-L6-v2", "listed"), ("claude-3-opus-20240229", "listed"),
    ("bert-base-multilingual-cased", "listed"), ("qwen9.1:9b", "family"), ("claude-opus-9-3", "family"),
    ("text-red-500", ""), ("claude-code", ""), ("int8", ""), ("base64", ""), ("transition", ""), ("my-app-2", ""), ("product-shot", ""),
])
def test_known(name, how):
    assert catalog.known(name) == how


def test_end_date():
    end = catalog.end_of("openai/gpt-4o-mini")
    assert end["date"] == "2027-01-14" and end["source"].startswith("https://developers.openai.com/") and end["next"]
    assert catalog.end_of("no-such-model-1") is None


@pytest.mark.parametrize("file, text", [
    ("a.go", 'Model: "gpt-4o-mini",'), ("A.java", '.modelName("gpt-4o-mini")'), ("a.ex", 'model: "gpt-4o-mini"'), ("a.zig", 'const model = "gpt-4o-mini";'),
    ("a.jl", 'model = "gpt-4o-mini"'), (".env.example", "OPENAI_MODEL=gpt-4o-mini"), ("app.yml", "  model: gpt-4o-mini"), ("a.lua", "local model = 'gpt-4o-mini'"),
])
def test_a_language_needs_no_rule(tmp_path, file, text):
    (tmp_path / file).write_text(text)
    assert [(m.name, m.role) for m in find(tmp_path)] == [("gpt-4o-mini", USED)]


@pytest.mark.parametrize("line, role", [
    ('if model.startswith("gpt-4o"):', MENTIONED), ('PRICES = {"gpt-4o": 2.5}', MENTIONED), ('x = pick("gpt-4o", "gpt-4o-mini", "gpt-4.1")', OPTION),
])
def test_role(tmp_path, line, role):
    (tmp_path / "a.py").write_text(line)
    assert {m.role for m in find(tmp_path)} == {role}


def test_command_address_and_weights(tmp_path):
    (tmp_path / "run.sh").write_text("ollama pull llama3.2:3b\n# ollama pull mistral\n")
    (tmp_path / "a.rs").write_text('let u = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent";\nlet f = "Some-New-Thing-7B-Q4_K_M.gguf";')
    assert {m.name for m in find(tmp_path)} == {"llama3.2:3b", "gemini-2.0-flash", "Some-New-Thing-7B-Q4_K_M.gguf"}


@pytest.mark.parametrize("text", ['json.dumps(body, model="x").encode("utf-8")', 'embed = load("bm25")'])
def test_encodings_and_formulas(tmp_path, text):
    (tmp_path / "a.py").write_text(text)
    assert find(tmp_path) == []


def test_a_minified_file_does_not_stop_the_scan(tmp_path):
    import time
    (tmp_path / "a.js").write_text('var model="gpt-4o-mini";' + 'a.b-c.d_e/f-g,"x",' * 20_000)
    start = time.monotonic()
    find(tmp_path)
    assert time.monotonic() - start < 10
