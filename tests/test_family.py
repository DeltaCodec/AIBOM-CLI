"""The models a model was made from, and what each one says it was trained on."""
import pytest

from aibom.panel import build
from aibom.scanner import hub
from aibom.scanner import training_summary as ts
from aibom.scanner.family import ALL, MEMBERS, NONE, NOT_READ, PART, Member, sentence, trace
from aibom.scanner.models import ModelFile


def line(first, **known):
    """The family of *first*. A member is (datasets, {origin: how}, summary)."""
    members = {n.replace("__", "-"): Member(n.replace("__", "-"), True, m[0], m[1], *m[2:]) for n, m in known.items()}
    return trace([first], members.get)[first]


def test_every_origin_is_followed_and_keeps_its_own_part():
    f = line("chat", chat=(["questions"], {"mix": "finetune"}), mix=([], {"a": "merge", "b": "merge"}), a=(["web"], {}), b=([], {"a": ""}))
    assert list(f.members) == ["chat", "mix", "a", "b"] and f.verdict == PART and f.members["a"].datasets == ["web"]


@pytest.mark.parametrize("known,verdict", [
    ({"m": (["x"], {})}, ALL), ({"m": ([], {})}, NONE), ({"m": ([], {}, "https://x.com/a.pdf")}, ALL), ({"m": (["x"], {"b": ""}), "b": ([], {})}, PART),
    ({"m": (["x"], {"gone": ""})}, PART), ({}, NOT_READ), ({"m": ([], {"b": ""}), "b": (["x"], {})}, PART),
])
def test_verdict(known, verdict):
    assert line("m", **known).verdict == verdict


@pytest.mark.parametrize("name,origin,copy", [
    ("unsloth/Qwen3-8B-GGUF", "Qwen/Qwen3-8B", True), ("x/Llama-3-8B-Instruct-AWQ", "m/Llama-3-8B-Instruct", True), ("x/phi-4-UD-Q4_K_M", "m/phi-4", True), ("x/phi-4-4.5bpw-exl2", "m/phi-4", True),
    ("x/phi-4-W4A16", "m/phi-4", True), ("nvidia/phi-4-NVFP4", "m/phi-4", True), ("x/phi-4-MLX-8bit", "m/phi-4", True), ("bartowski/cognitive_Dolphin-24B-GGUF", "cognitive/Dolphin-24B", True),
    ("HuggingFaceTB/SmolLM2-1.7B-Instruct", "HuggingFaceTB/SmolLM2-1.7B", False), ("x/Qwen3-Coder-30B-Golang-MLX-3bit", "Qwen/Qwen3-Coder-30B", False),
    ("x/petit-31b-roleplay-ja-gguf", "x/petit-31b", False), ("x/Qwen2.5-7B-DPO-GGUF", "Qwen/Qwen2.5-7B", False), ("x/Qwen2.5-7B-urdu", "Qwen/Qwen2.5-7B", False),
])
def test_a_copy_is_told_by_its_name_too(name, origin, copy):
    f = trace([name], {name: Member(name, True, [], {origin: "quantized"}), origin: Member(origin, True, ["web"])}.get)[name]
    assert f.members[name].copy is copy and f.verdict == (ALL if copy else PART)


def test_a_copy_that_says_more_than_a_closed_original_is_kept():
    f = trace(["a/m-GGUF"], {"a/m-GGUF": Member("a/m-GGUF", True, ["x"], {"b/m": "quantized"})}.get)["a/m-GGUF"]
    assert not f.members["a/m-GGUF"].copy and f.verdict == PART


def test_circles_and_endless_lines_stop():
    assert list(line("a", a=([], {"b": ""}), b=([], {"a": ""})).members) == ["a", "b"]
    endless = trace(["0"], lambda n: Member(n, True, ["d"], {str(int(n) + 1): "finetune"}))["0"]
    wide = trace(["0"], lambda n: Member(n, True, ["d"], {f"{i}": "merge" for i in range(1, 60)} if n == "0" else {}))["0"]
    assert endless.cut and endless.verdict == PART and wide.cut and len(wide.members) == MEMBERS


def test_no_page_is_read_twice():
    asked = []
    trace(["a", "b"], lambda n: asked.append(n) or Member(n, True, [], {} if n == "base" else {"base": ""}))
    assert sorted(asked) == ["a", "b", "base"]


def test_sentences():
    def said(first="m", **known):
        return sentence(line(first, **known).as_dict(), "en"), sentence(line(first, **known).as_dict(), "pt")
    assert said(m=(["x", "y"], {"b": "finetune"}), b=([], {"root": ""}), root=([], {})) == (
        "Training declared in part: 2 datasets, but root and 1 more list no datasets",
        "Treino declarado em parte: 2 datasets, mas root e mais 1 não listam datasets")
    assert said(m=(["x"], {}, "https://x.com/a.pdf"))[0] == "Training declared: 1 dataset and 1 public summary"
    assert said(m=(["x"], {"gone": ""}))[1] == "Treino declarado em parte: 1 dataset, mas a página de gone não abriu"
    assert "could not be read" in said()[0] and "lists no datasets" in said(m=([], {}))[0]


def test_from_the_hub_to_the_page(monkeypatch, minimal_bom):
    answers = {"a/chat": {"cardData": {"base_model": ["a/base"], "datasets": ["a/questions"]}, "tags": ["base_model:finetune:a/base", "base_model:a/base"]},
               "a/base": {"cardData": {"base_model": [{"name": "a/old"}, 7, "../x"], "datasets": "web"}}, "a/old": {"cardData": {"datasets": {"bad": 1}}}}

    def get(url, **_):
        found = answers.get(url.removeprefix(hub.HF_API_BASE + "/"))
        return type("R", (), {"status_code": 200 if found else 404, "json": lambda _: found, "raise_for_status": lambda _: None})()
    monkeypatch.setattr(hub.requests, "get", get)
    monkeypatch.setattr(ts, "_read", {"a/chat": "", "a/base": "", "a/old": "[EU public summary](https://x.com/a.pdf)"}.get)
    models = [ModelFile(name=i, path="", size_bytes=0, source=s, source_id=i, level="used") for i, s in
              (("a/chat", "huggingface"), ("google/gemma-3-4b-it", "unknown"), ("openai/gpt-4o", "unknown"), ("../x", "huggingface"))]
    cards = {"a/chat": hub._fetch_model_card("a/chat")}
    hub.trace_training(models, cards)
    assert [m.family and m.family.verdict for m in models] == [ALL, NOT_READ, None, None]
    assert cards["a/chat"].inherited == [("web", "a/base")] and models[0].training_summary.model == "a/old"

    bom = minimal_bom | {"elements": [{"type": "ai_model", "name": "a/chat", "modelSource": "huggingface", "trainingLine": models[0].family.as_dict()}]}
    shown = build(bom, "en")["models"][0]["training"]
    assert [(r["model"], r["how"], r["depth"]) for r in shown["rows"]] == [("a/chat", "", 0), ("a/base", "finetune", 1), ("a/old", "", 2)] and shown["rows"][2]["summary"]
    bom["elements"][0]["trainingLine"]["models"][2]["summary"] = "javascript:alert(1)"
    assert build(bom, "en")["models"][0]["training"]["rows"][2]["summary"] == ""
