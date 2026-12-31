"""Finding the public summary of training content in the page of a model. The pages here copy the wording of real ones."""
import pytest

from aibom.scanner import training_summary as ts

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


def test_the_closest_model_of_the_line_with_a_summary(monkeypatch):
    monkeypatch.setattr(ts, "_read", {"a/small": "nothing", "a/big": "[EU public summary](https://x.com/a.pdf)"}.get)
    pages = ts.look_all({"a/small", "a/big", "a/closed"})
    assert ts.nearest("a/small", ["a/small", "a/big"], pages) == ts.TrainingSummary(ts.PUBLISHED, "https://x.com/a.pdf", "a/big")
    assert ts.nearest("a/small", ["a/small"], pages).state == ts.NOT_FOUND and ts.nearest("a/closed", ["a/closed", "a/small"], pages).state == ts.NOT_READ
