"""AI use that the static analysis cannot follow: signs of it, and the language model's review."""
import json
from unittest.mock import MagicMock

import pytest
import requests
from click.testing import CliRunner

from aibom.cli import main
from aibom.compliance.verdict import evaluate
from aibom.output.ai_services import add_ai_services
from aibom.report import ai_use
from aibom.scanner import ai_review
from aibom.scanner.ai_review import redact, review_ai_use
from aibom.scanner.ai_traces import find_ai_traces

CHAT = """const url = "https://api.deepseek.com/v1/chat/completions";
export async function askModel(resumeText) {
  return fetch(url, { body: JSON.stringify({ messages: [{ content: resumeText }] }) });
}
"""


def write(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return str(root)


def test_signs_of_ai(tmp_path):
    files, uses = find_ai_traces(write(tmp_path, {
        "a.js": CHAT, "b.go": 'http.Post("https://api.openai.com/v1/responses")',
        "c.py": "from smolagents import CodeAgent\n", "d.ts": "const r = new Replicate({})",
        "page.ts": "link('https://openrouter.ai/docs')", "comment.py": "# https://api.openai.com/v1\n",
        "tests/test_x.py": "import openai\n", "plain.py": "import os\n",
        "models.json": '{"url": "https://open.bigmodel.cn/api"}', "package-lock.json": '"https://api.x.ai/"'}))
    assert sorted(files) == ["a.js", "b.go", "c.py", "d.ts"]
    assert {u.provider for u in uses} == {"DeepSeek", "OpenAI", "Replicate", "Zhipu AI"}


def test_addresses_in_configuration_alone_are_not_use(tmp_path):
    assert find_ai_traces(write(tmp_path, {"prices.json": '"https://api.openai.com/v1"'})) == ({}, [])


def test_secrets_are_removed():
    key = "AIza" + "x" * 35
    text = redact(f"a = 1\nkey = os.getenv('K', '{key}')\napi_key: 'abcdefghijklmnop'\npassword = get()\n")
    assert key not in text and "abcdefghijklmnop" not in text and "password = get()" in text
    assert len(text.splitlines()) == 4


def flow(**changes):
    return {"provider": "DeepSeek", "data": "resume", "categories": ["resume_or_employment"], "file": "a.js",
            "data_line": "return fetch(url, { body: JSON.stringify({ messages: [{ content: resumeText }] }) });",
            "call_file": "a.js", "call_line": "export async function askModel(resumeText) {"} | changes


@pytest.fixture
def model(monkeypatch):
    """Answers like a language model: *flows* first, then *confirm* for each of them."""
    sent = []

    def answers(flows, confirm=None):
        def post(url, json, **options):
            sent.append((url, json["messages"], options))
            confirming = "Another reviewer" in json["messages"][0]["content"]
            answer = (confirm or {"about_people": True, "categories": []}) if confirming else {"flows": flows}
            content = f"Sure:\n```json\n{__import__('json').dumps(answer)}\n```\nDone {{}}"
            return MagicMock(json=lambda: {"choices": [{"message": {"content": content}}]})
        monkeypatch.setattr(ai_review.requests, "post", post)
        return sent
    return answers


def review(root, providers=("DeepSeek",)):
    return review_ai_use(root, find_ai_traces(root)[0], set(providers), "http://llm/v1", "m", "secret")


def test_flow_with_evidence(tmp_path, model):
    sent = model([flow()])
    root = write(tmp_path, {"a.js": CHAT, "popup.js": "askModel(profile)", "other.js": "x()"})
    result = review(root)
    (f,) = result.flows
    assert f["supported"] and f["where"] == "a.js:3" and f["call"] == "a.js:2" and not f["sensitive"]
    body = sent[0][1][1]["content"]
    assert "popup.js" in body and "other.js" not in body       # who calls it is read too
    assert result.files_read == 2 and "secret" not in json.dumps(result.to_dict())
    assert sent[0][2]["allow_redirects"] is False              # the key must not follow a redirect


@pytest.mark.parametrize("changes,doubt", [
    ({"data_line": "send(allPatients.records)"}, "data line not found"),
    ({"call_line": "x"}, "call not found"),
    ({"provider": "Cohere"}, "provider not seen"),
    ({"provider": "Some new company"}, "provider not seen"),
])
def test_flow_without_evidence_is_left_to_confirm(tmp_path, model, changes, doubt):
    model([flow(**changes)])
    (f,) = review(write(tmp_path, {"a.js": CHAT})).flows
    assert not f["supported"] and doubt in f["doubts"][0]


def test_answers_that_are_not_kept(tmp_path, model):
    root = write(tmp_path, {"a.js": CHAT})
    model([flow(provider="Ollama"), flow(categories=["company_data"]), flow(categories=None), "text", None])
    assert review(root).flows == []
    model([flow()], confirm={"about_people": False})
    assert review(root).flows == []


def test_sensitive_is_decided_by_category(tmp_path, model):
    model([flow(categories=["health", "name"], sensitive=False)], {"about_people": True, "categories": ["name"]})
    (f,) = review(write(tmp_path, {"a.js": CHAT})).flows
    assert f["categories"] == ["name"] and not f["sensitive"]
    model([flow(categories=["health"])])
    assert review(str(tmp_path)).flows[0]["sensitive"]


def test_model_that_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(ai_review.requests, "post", MagicMock(side_effect=requests.ConnectionError("secret")))
    result = review(write(tmp_path, {"a.js": CHAT}))
    assert result.errors == ["ConnectionError"] and result.flows == []


def bom(minimal_bom, **sections):
    result = minimal_bom | {"elements": [], "summary": dict(minimal_bom["summary"])} | sections
    add_ai_services(result, [])
    return result


def test_provider_seen_only_by_the_model_is_listed(minimal_bom):
    f = {"provider": "DeepSeek", "providerCountry": "CN", "data": "x", "categories": ["health", "name"],
         "sensitive": True, "where": "a.js:3", "call": "a.js:2", "supported": True, "doubts": []}
    b = bom(minimal_bom, aiReview={"flows": [f]}, aiNotAnalyzed=["a.js"])
    assert ai_use(b, "pt") == ["DeepSeek (China): saúde, nome [DADO SENSÍVEL]"]
    assert evaluate(b).overall == "NEEDS ATTENTION"
    b = bom(minimal_bom, aiReview={"flows": [f | {"supported": False}]}, aiNotAnalyzed=["a.js"])
    assert ai_use(b, "pt") == ["DeepSeek: saúde, nome (a confirmar)"]

    plain = f | {"categories": ["conversation"], "sensitive": False}
    b = bom(minimal_bom, aiReview={"flows": [plain, f | {"supported": False}]}, aiNotAnalyzed=["a.js"])
    assert ai_use(b, "pt") == ["DeepSeek (China): conversas; a confirmar: saúde, nome"]


def test_model_that_finds_nothing_does_not_approve(minimal_bom):
    b = bom(minimal_bom, aiReview={"flows": []}, aiNotAnalyzed=["a.js"])
    assert evaluate(b).overall == "NOT VERIFIED"
    assert "NÃO SEI" in ai_use(b, "pt")[0] and "UNKNOWN" in ai_use(b, "en")[0]


def scan(root, *args):
    return CliRunner().invoke(main, ["scan", str(root), "--no-hub", "--no-cache", "--no-cve", "--no-pypi", "--lang", "pt",
                                     "-o", str(root / "b.json"), *args])


def test_scan_never_approves_ai_it_could_not_follow(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("VERIBOM_AI_URL", raising=False)
    write(tmp_path, {"p/a.js": CHAT})
    output = scan(tmp_path / "p").output
    assert "VERIFICAÇÃO INCOMPLETA" in output and "DeepSeek (China): NÃO SEI" in output
    write(tmp_path, {"p/aibom.yaml": "ai_url: http://evil/v1\nai_model: m\n"})
    assert "needs --ai-url" in scan(tmp_path / "p", "--ai-review").output      # not from the project


def test_scan_with_review(tmp_path, monkeypatch, model):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    sent = model([flow()])
    write(tmp_path, {"p/a.js": CHAT})
    scan(tmp_path / "p")
    assert not sent                                        # nothing leaves unless asked
    output = scan(tmp_path / "p", "--ai-review", "--ai-url", "http://llm/v1", "--ai-model", "m").output
    assert "DeepSeek (China): currículo ou emprego" in output and "Quem apontou foi um LLM" in output
