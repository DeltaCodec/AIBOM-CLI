"""Tests for AI services as components of the supply chain."""
import io
import json

import pytest
from spdx_python_model import v3_0_1 as spdx3

from aibom.compliance.lgpd import apply_declaration, draft_section
from aibom.output import add_ai_services, to_spdx3
from aibom.scanner.llm_apis import SdkUse, scan_llm_apis


def scan(tmp_path, **files):
    for name, text in files.items():
        (tmp_path / name.replace("__", ".")).write_text(text)
    uses = []
    calls = scan_llm_apis(str(tmp_path), [], [], uses)
    return calls, uses


def services(tmp_path, **files):
    calls, uses = scan(tmp_path, **files)
    bom = {"elements": [], "summary": {}, "llmApiCalls": [c.to_dict() for c in calls]}
    add_ai_services(bom, uses)
    return bom


def call(model, content="x", client="from openai import OpenAI\nc = OpenAI()\n"):
    return f"{client}c.chat.completions.create(model='{model}', messages=[{content}])\n"


def test_one_component_per_provider_and_model(tmp_path):
    bom = services(tmp_path, a__py=call("gpt-4o") + call("gpt-4o", "cliente.cpf"),
                   b__py=call("gpt-4o-2024-08-06", "paciente.diagnostico"))
    a, b = bom["elements"]
    assert (a["model"], a["versionPinned"], a["personalData"], a["sensitiveData"]) == (
        "gpt-4o", False, "found", False)
    assert a["detectedIn"] == ["a.py:3", "a.py:6"]
    assert (b["model"], b["versionPinned"], b["sensitiveData"]) == ("gpt-4o-2024-08-06", True, True)
    assert bom["summary"] == {"totalAiServices": 2, "aiSuppliers": ["OpenAI"]}


def test_supplier_is_not_always_who_trained_the_model(tmp_path):
    s, = services(tmp_path, a__py=(
        "import boto3\nb = boto3.client('bedrock-runtime', region_name='sa-east-1')\n"
        "b.converse(modelId='us.anthropic.claude-3-5-sonnet-20241022-v2:0', messages=m)\n"))["elements"]
    assert (s["provider"], s["modelProvider"], s["regions"]) == ("AWS (Bedrock)", "Anthropic", ["sa-east-1"])


@pytest.mark.parametrize("code,provider", [
    ("import OpenAI from 'openai'", "OpenAI"),
    ('const A = require("@anthropic-ai/sdk")', "Anthropic"),
    ("import { openai } from '@ai-sdk/openai'", "OpenAI"),
    ("const m = await import('@google/genai')", "Google"),
    ("import { x } from '@anthropic-ai/sdk/resources'", "Anthropic"),
    ("import OpenAI from 'openai'\nnew OpenAI({baseURL: 'https://openrouter.ai/api/v1'})", "OpenRouter"),
    ("import OpenAI from 'openai'\nnew OpenAI({ baseURL: process.env.URL })", "unknown provider"),
    ("fetch('https://api.deepseek.com/chat', { body: x })", "DeepSeek"),
    ("import ollama from 'ollama'", "local model"),
])
def test_javascript_providers(tmp_path, code, provider):
    s, = services(tmp_path, a__ts=code)["elements"]
    assert s["provider"] == provider and s["personalData"] == "undetermined"
    assert s["model"] is None and s["versionPinned"] is None


@pytest.mark.parametrize("code", [
    "// import OpenAI from 'openai'", "import x from 'openai-tokens'", "import { generateText } from 'ai'",
    "const docs = 'https://api.openai.com/v1'", "const text = 'made by openai'",
])
def test_javascript_without_a_provider(tmp_path, code):
    assert services(tmp_path, a__ts=code)["elements"] == []


def test_import_adds_nothing_when_calls_were_found(tmp_path):
    bom = services(tmp_path, a__py=call("gpt-4o"), b__ts="import OpenAI from 'openai'",
                   c__py="import anthropic\ngetattr(anthropic, n)()")
    assert [(s["provider"], s["evidence"]) for s in bom["elements"]] == [
        ("Anthropic", "library or address: anthropic"), ("OpenAI", "call")]


def test_spdx_export(tmp_path):
    bom = services(tmp_path, a__py=call("gpt-4o", "paciente.diagnostico"), b__ts="import o from 'ollama'")
    bom |= {"name": "x", "createdAt": "2026-12-30T00:00:00Z"}
    graph = to_spdx3(bom)["@graph"]
    by_name = {e.get("name"): e for e in graph}
    service, supplier = by_name["OpenAI: gpt-4o"], by_name["OpenAI"]
    assert service["suppliedBy"] == supplier["spdxId"] and supplier["type"] == "Organization"
    assert service["ai_useSensitivePersonalInformation"] == "yes"
    assert "suppliedBy" not in by_name["local model"]
    depends = next(e for e in graph if e.get("relationshipType") == "dependsOn")
    assert service["spdxId"] in depends["to"]

    import io
    import json
    objects = spdx3.SHACLObjectSet()
    spdx3.JSONLDDeserializer().read(io.BytesIO(json.dumps(to_spdx3(bom)).encode()), objects)
    assert not objects.link()


def test_lgpd_asks_about_providers_seen_only_in_javascript():
    uses = [SdkUse("web/a.ts", "Anthropic", "@anthropic-ai/sdk"), SdkUse("b.ts", "local model", "ollama")]
    def messages(section):
        bom = {"personalData": [], "llmApiCalls": []}
        apply_declaration(bom, section, sdk_uses=uses)
        return [f["message"] for f in bom["lgpd"]["findings"] if f["requirement"] == "DIR-7"]
    assert len(messages({})) == 1 and "Anthropic" in messages({})[0]
    assert messages({"apis_sem_dados_pessoais": [{"quem": "Anthropic", "motivo": "só código"}]}) == []
    assert '"Anthropic", pais: "US"' in draft_section({}, uses)


def test_test_files_do_not_add_suppliers(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text(call("gpt-4o"))
    (tmp_path / "chat.test.ts").write_text("import A from '@anthropic-ai/sdk'")
    bom = services(tmp_path, latest__ts="import G from 'groq-sdk'")
    assert [(s["provider"], s["testOnly"]) for s in bom["elements"]] == [("Groq", False), ("OpenAI", True)]
    assert bom["summary"]["aiSuppliers"] == ["Groq"]


def test_origin_and_training_go_to_spdx(minimal_bom):
    line = {"verdict": "part", "models": [
        {"model": "a/m-GGUF", "state": "declares", "datasets": ["a/x"], "madeFrom": {"a/m": "quantized"}, "copy": True},
        {"model": "a/m", "state": "declares", "datasets": ["a/x"], "citedInText": ["a/y"], "summary": "https://x.com/s.pdf", "madeFrom": {"b/base": "finetune", "gone": ""}},
        {"model": "b/base", "state": "silent"}]}
    bom = minimal_bom | {"name": "p", "createdAt": "2026-12-31T00:00:00Z", "documentNamespace": "https://example.com/p", "elements": [{"type": "ai_model", "name": "m", "SPDXID": "SPDXRef-Model-m", "trainingLine": line}, {"type": "dataset", "name": "A/X", "SPDXID": "SPDXRef-Dataset-x"}]}
    document = to_spdx3(bom)
    objects = spdx3.SHACLObjectSet()
    spdx3.JSONLDDeserializer().read(io.BytesIO(json.dumps(document).encode()), objects)              # the official reader accepts it
    graph = document["@graph"]
    names = {e["spdxId"]: e.get("name") for e in graph if "spdxId" in e}
    relations = {(names[e["from"]], e["relationshipType"], tuple(names[t] for t in e["to"])) for e in graph if e["type"] == "Relationship"}
    assert {("a/m", "hasVariant", ("m",)), ("a/m", "trainedOn", ("A/X", "a/y")), ("a/m", "descendantOf", ("b/base",))} <= relations
    assert not any(kind == "trainedOn" and who in ("m", "b/base") for who, kind, _ in relations)
    packages = {e["name"]: e for e in graph if e["type"] == "ai_AIPackage"}
    assert packages["a/m"]["externalRef"][0]["locator"] == ["https://x.com/s.pdf"] and "names no training dataset" in packages["b/base"]["ai_informationAboutTraining"]
