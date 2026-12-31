"""
Fetch model metadata from HuggingFace Hub API.
Enriches ModelFile entries with base model lineage, training datasets, and license.
"""
import re
import time
from dataclasses import dataclass, field
from typing import Optional

import requests

from aibom import __version__
from aibom.scanner.training_summary import look_all

HF_API_BASE = "https://huggingface.co/api/models"
_REQUEST_TIMEOUT = 10
_RATE_LIMIT_DELAY = 0.5  # seconds between requests

# Only allow model IDs matching HF's own naming rules: optional org/name or just name
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]*(/[A-Za-z0-9][A-Za-z0-9._\-]*)?$")

# Names that a gateway also uses, of models with a page on the Hub
_OPEN = re.compile(r"(?:google/(?:\w*gemma|flan|vit|bert|siglip)|openai/(?:whisper|clip|gpt-oss)|mistralai/[A-Z])")


def _validate_model_id(model_id: str) -> bool:
    """Return True only for safe HF model IDs — rejects path traversal and injections."""
    return (
        isinstance(model_id, str)
        and 1 <= len(model_id) <= 200
        and ".." not in model_id
        and bool(_MODEL_ID_RE.match(model_id))
    )


@dataclass
class HFModelCard:
    model_id: str
    license: Optional[str] = None
    base_model: Optional[str] = None
    base_model_relation: Optional[str] = None  # "finetune", "quantization", "merge", etc.
    training_datasets: list[str] = field(default_factory=list)
    datasets_from: Optional[str] = None  # base model whose card declares training_datasets
    tags: list[str] = field(default_factory=list)
    pipeline_tag: Optional[str] = None
    library_name: Optional[str] = None
    downloads: Optional[int] = None
    likes: Optional[int] = None
    private: bool = False
    raw: dict = field(default_factory=dict)


def enrich_models(models: list, quiet: bool = False) -> dict[str, HFModelCard]:
    """
    For each ModelFile with source='huggingface' and a source_id,
    fetch metadata from the HF Hub API.
    Returns a dict mapping source_id -> HFModelCard.
    """
    cards: dict[str, HFModelCard] = {}
    hf_models = [m for m in models if m.source == "huggingface" and m.source_id]

    for i, model in enumerate(hf_models):
        model_id = model.source_id
        if model_id in cards:
            continue
        if i > 0:
            time.sleep(_RATE_LIMIT_DELAY)
        card = _fetch_model_card(model_id)
        if card:
            cards[model_id] = card

    return cards


def find_training_summaries(models: list, cards: dict[str, HFModelCard]) -> None:
    """Look for the public summary of training content in the page of each model. A closed page has no card, and is told apart."""
    def of_the_hub(m) -> bool:
        return m.level != "option" and _validate_model_id(m.source_id) and (m.source == "huggingface" or bool(_OPEN.match(m.source_id)))
    ids = {m.source_id for m in models if of_the_hub(m)}
    bases = {i: cards[i].base_model if i in cards else None for i in sorted(ids)}
    found = look_all({i: b if isinstance(b, str) and _validate_model_id(b) else "" for i, b in bases.items()})
    for m in models:
        m.training_summary = found.get(m.source_id) if of_the_hub(m) else None


def inherit_training_datasets(cards: dict[str, HFModelCard], depth: int = 3) -> None:
    """Fill in training_datasets from the closest base model that declares them.

    Most fine-tuned and quantized models say nothing about training data themselves.
    """
    for card in cards.values():
        if card.training_datasets or not card.base_model or not _validate_model_id(card.base_model):
            continue
        for ancestor in resolve_lineage(card.base_model, depth):
            if ancestor.training_datasets:
                card.training_datasets = ancestor.training_datasets
                card.datasets_from = ancestor.model_id
                break


def _fetch_model_card(model_id: str) -> Optional[HFModelCard]:
    if not _validate_model_id(model_id):
        return None
    try:
        resp = requests.get(
            f"{HF_API_BASE}/{model_id}",
            timeout=_REQUEST_TIMEOUT,
            headers={"User-Agent": f"veribom/{__version__}"},
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException:
        return None

    card_data = data.get("cardData") or {}
    tags = data.get("tags") or []

    base_model = card_data.get("base_model")
    base_model_relation = None
    if isinstance(base_model, list):
        # newer card format: list of {name, relation}
        if base_model and isinstance(base_model[0], dict):
            base_model_relation = base_model[0].get("relation")
            base_model = base_model[0].get("name")
        else:
            base_model = base_model[0] if base_model else None

    datasets = card_data.get("datasets") or []
    if isinstance(datasets, str):
        datasets = [datasets]

    license_val = card_data.get("license") or data.get("license")

    return HFModelCard(
        model_id=model_id,
        license=license_val,
        base_model=base_model,
        base_model_relation=base_model_relation,
        training_datasets=datasets,
        tags=tags,
        pipeline_tag=data.get("pipeline_tag"),
        library_name=data.get("library_name"),
        downloads=data.get("downloads"),
        likes=data.get("likes"),
        private=data.get("private", False),
        raw=data,
    )


def resolve_lineage(model_id: str, depth: int = 3) -> list[HFModelCard]:
    """
    Walk base_model chain up to `depth` hops.
    Returns list ordered from the queried model to its root ancestor.
    """
    lineage: list[HFModelCard] = []
    seen: set[str] = set()
    current_id = model_id

    for _ in range(depth):
        if current_id in seen:
            break
        seen.add(current_id)
        card = _fetch_model_card(current_id)
        if not card:
            break
        lineage.append(card)
        if not card.base_model or card.base_model == current_id:
            break
        if not _validate_model_id(card.base_model):
            break
        current_id = card.base_model
        time.sleep(_RATE_LIMIT_DELAY)

    return lineage
