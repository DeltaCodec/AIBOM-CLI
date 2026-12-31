"""The training datasets that a page only links in its text. The pages copy the wording of real ones."""
import pytest

from aibom.scanner import hub
from aibom.scanner import training_summary as ts
from aibom.scanner.cited_data import find
from aibom.scanner.models import ModelFile

D = "https://huggingface.co/datasets/"


@pytest.mark.parametrize("page", [
    f"We trained on a filtered version of [X]({D}a/x). The details are in the paper.",
    f"## Training data\n\nThe mix:\n\n| Name | Hours |\n|---|---|\n| [X]({D}a/x) | 10 |",
    f"## Model\n\nIt was fine-tuned on these sets:\n- [X]({D}a/x)\n- other",
    f"### Training details\n#### Data\n- **First**: [X]({D}a/x) (38k samples)",
    f"Fine-tuned on [X]({D}a/x) and evaluated on our own questions.",
    f"Models were trained on [X]({D}a/x) ([CC BY 3.0](https://creativecommons.org)), under its license.",
    f'<a href="{D}a/x">training data</a>',
])
def test_training_data(page):
    assert find("# M\n\n" + page) == ["a/x"]


@pytest.mark.parametrize("page", [
    f"---\ndatasets:\n- a/x\nurl: {D}a/x\n---\nNothing here.",
    f"## Training data\n![logo]({D}a/x/resolve/main/logo.png)", f'## Training\n<img src="{D}a/x/resolve/main/a.jpg">',
    f"## Evaluation\nScored on [X]({D}a/x).", f"## Training\nTrained on private data and evaluated on [X]({D}a/x).",
    f"## Training and quantization\nCalibration set: [X]({D}a/x)", f"```python\n# trained on\nload('{D}a/x')\n```",
    f"## How to fine-tune\nBy default we use [X]({D}a/x).", f"See also [X]({D}a/x).", f"The model was used in the creation of [X]({D}a/x).",
    f"## Results\n| [X]({D}a/x) | 58% |", f"Released under [Apache]({D}choosealicense/licenses/blob/main/markdown/apache-2.0.md), trained by us.",
])
def test_other_links(page):
    assert find(page) == []


def test_from_the_page_to_the_line(monkeypatch):
    cards = {"a/m": {"cardData": {"datasets": ["a/listed"]}}, "a/m-GGUF": {"cardData": {"base_model": "a/m"}, "tags": ["base_model:quantized:a/m"]}}
    text = f"Trained on [L]({D}A/Listed) and [X]({D}a/x)."

    def get(url, **_):
        found = cards.get(url.removeprefix(hub.HF_API_BASE + "/"))
        return type("R", (), {"status_code": 200 if found else 404, "json": lambda _: found, "raise_for_status": lambda _: None})()
    monkeypatch.setattr(hub.requests, "get", get)
    monkeypatch.setattr(ts, "_read", {"a/m": text, "a/m-GGUF": text}.get)
    model = ModelFile(name="m", path="", size_bytes=0, source="huggingface", source_id="a/m-GGUF", level="used")
    own = {"a/m-GGUF": hub._fetch_model_card("a/m-GGUF")}
    hub.trace_training([model], own)
    line = model.family.as_dict()
    assert line["verdict"] == "all" and line["models"][1]["datasets"] == ["a/listed"] and line["models"][1]["citedInText"] == ["a/x"]      # listed once
    assert line["models"][0]["copy"]                              # its page repeats what the original says
    assert ("a/x", "a/m") in own["a/m-GGUF"].cited and own["a/m-GGUF"].inherited == [("a/listed", "a/m")]
