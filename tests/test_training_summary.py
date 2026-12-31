"""Finding the public summary of training content in the page of a model. The pages here copy the wording of real ones."""
import pytest

from aibom.panel import build
from aibom.scanner import training_summary as ts
from aibom.scanner.hub import HFModelCard, find_training_summaries
from aibom.scanner.models import ModelFile

HERE = "https://huggingface.co/a/b"
LAW = "https://digital-strategy.ec.europa.eu/en/library/explanatory-notice-and-template-public-summary-training-content-general-purpose-ai-models"


@pytest.mark.parametrize("page,url", [
    ("see the [Public Summary of Training Content](https://x.com/a.pdf).", "https://x.com/a.pdf"),
    ("The public summary of training content is available [here](https://x.com/m/b.pdf). See more.", "https://x.com/m/b.pdf"),
    (f"must provide a Public Summary of Training Content by a [template]({LAW}).\nfind it in its [Space](https://hf.co/spaces/x/eu-data-transparency)", "https://hf.co/spaces/x/eu-data-transparency"),
    ("#### EU AI Act\n- [Model_EU_Public_Summary.pdf](https://x.com/s.pdf)\n- [Code_of_Practice.pdf](https://x.com/c.pdf)", "https://x.com/s.pdf"),
    ("| Summary about the content used for training (according to the template) | <https://x.com/m_-_data_summary.pdf> |", "https://x.com/m_-_data_summary.pdf"),
    ("[Training Data Documentation](https://x.ai/docs/)", "https://x.ai/docs/"),
    ("## Data Summary\nhttps://huggingface.co/m/x/blob/main/data_summary_card.md", "https://huggingface.co/m/x/blob/main/data_summary_card.md"),
    ('<td><a href="https://x.com/Public-Summary-of-Training-Content.pdf">Read</a></td>', "https://x.com/Public-Summary-of-Training-Content.pdf"),
    ("### 3. Public Summary of Training Data — Article 53(1)(d)\n" + "| Law | Public texts of the official gazette | None |\n" * 6, HERE),
])
def test_found(page, url):
    assert ts.find("# Model\n\n" + page, HERE) == url


@pytest.mark.parametrize("page", [
    "", f"The law asks for a Public Summary of Training Content, see the [template]({LAW}).", "**Public Data Summary:** N/A", "### Training Summary\n" + "loss 0.1 " * 60,
    "Numbers: [`training_summary.json`](training_summary.json)", "- training data summary: see upstream dataset cards", "```\n[Public Summary of Training Content](https://x.com/a.pdf)\n```",
    "No public training-content summary exists for this model.", "## Training data summary\nTo do", "[Validation summary](https://x.com/validation_summary.pdf)", "[broken](https://[)",
])
def test_not_found(page):
    assert ts.find(page, HERE) == ""


def pages(monkeypatch, **known):
    monkeypatch.setattr(ts, "_read", lambda m: known.get(m.split("/")[1]))


def test_the_model_it_was_made_from_counts_and_is_named(monkeypatch):
    pages(monkeypatch, small="nothing", big="[EU public summary](https://x.com/a.pdf)")
    assert ts.look("a/small", "a/big") == ts.TrainingSummary(ts.PUBLISHED, "https://x.com/a.pdf", "a/big")
    assert ts.look("a/small").state == ts.NOT_FOUND and ts.look("a/closed").state == ts.NOT_READ
    assert ts.look("a/closed", "a/small").state == ts.NOT_READ                     # the page of another says nothing about this one


def test_closed_models_are_told_apart(monkeypatch):
    pages(monkeypatch, open="nothing")
    models = [ModelFile(name=i, path="", size_bytes=0, source="huggingface", source_id=i) for i in ("a/open", "a/closed", "../x")] + [ModelFile(name=i, path="", size_bytes=0, source_id=i, level="used") for i in ("google/gemma-3-4b-it", "openai/gpt-4o")] + [ModelFile(name="m", path="m.gguf", size_bytes=1, source="local")]
    find_training_summaries(models, {"a/open": HFModelCard("a/open", base_model=["bad"])})
    assert [getattr(m, "training_summary", None) and m.training_summary.state for m in models] == [ts.NOT_FOUND, ts.NOT_READ, None, ts.NOT_READ, None, None]


def test_shown_in_the_page(minimal_bom):
    def shown(**summary):
        bom = minimal_bom | {"elements": [{"type": "ai_model", "name": "a/b", "modelSource": "huggingface", "sourceId": "a/b", "trainingSummary": summary}]}
        return build(bom, "en")["models"][0]["summary"]
    assert shown(state="published", url="https://x.com/a.pdf", foundIn="a/b", checked="2026-12-31") == ["sumYes", "https://x.com/a.pdf", "", "2026-12-31"]
    assert shown(state="published", url="https://x.com/a.pdf", foundIn="a/base", checked="")[2] == "a/base"
    assert shown(state="published", url="javascript:alert(1)") is None and shown(state="not found", checked="2026-12-31")[0] == "sumNo"
