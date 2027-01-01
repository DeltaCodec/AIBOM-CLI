"""
Fetch model metadata from HuggingFace Hub API.
Enriches ModelFile entries with base model lineage, training datasets, and license.
"""
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Optional

import requests

from aibom import __version__
from aibom.scanner.catalog import listed_repo
from aibom.scanner.family import NOT_READ, RELATIONS, Member, trace
from aibom.scanner.training_summary import look_all, nearest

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
    origins: dict[str, str] = field(default_factory=dict)  # every model it was made from, and how
    inherited: list[tuple[str, str]] = field(default_factory=list)  # (dataset, model of the line that declares it)
    cited: list[tuple[str, str]] = field(default_factory=list)  # the same, for those only linked in the text of a page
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


def read_licenses(models: list, cards: dict[str, HFModelCard]) -> dict[str, HFModelCard]:
    """Write in each model the license that its page gives, however the code loads the model. Returns the pages read, with the *cards*.

    Only names already public are asked for: those of the list of the Hub that comes with veribom."""
    def has_a_page(name: str) -> bool:
        return _validate_model_id(name) and (listed_repo(name) or bool(_OPEN.match(name)))

    wanted = sorted({m.source_id for m in models if m.source_id and m.source_id not in cards and has_a_page(m.source_id)})
    with ThreadPoolExecutor(6) as pool:
        pages = {**cards, **{n: c for n, c in zip(wanted, pool.map(_fetch_model_card, wanted)) if c}}
    for m in models:
        if not m.license and m.source_id in pages:
            m.license = pages[m.source_id].license
    return pages


def _license(card: dict, tags: list) -> Optional[str]:
    """The license as the author wrote it. "other" says nothing: the name comes beside it."""
    found = card.get("license") or next((str(t)[8:] for t in tags if str(t).startswith("license:")), None)
    if isinstance(found, list):
        found = " OR ".join(x for x in found if isinstance(x, str)) if len(found) > 1 else next(iter(found), None)
    if not isinstance(found, str) or found.lower() == "unknown":
        return None
    name = card.get("license_name")
    return name.strip() if found.lower() == "other" and isinstance(name, str) and name.strip() else found


def trace_training(models: list, cards: dict[str, HFModelCard], pages_read: dict[str, HFModelCard] | None = None) -> None:
    """Follow each used model back to those it was made from, with what each one says of its training."""
    def of_the_hub(m) -> bool:
        return m.level != "option" and _validate_model_id(m.source_id) and (m.source == "huggingface" or bool(_OPEN.match(m.source_id)))

    def read(name: str) -> Optional[Member]:
        card = (pages_read or cards).get(name) or _fetch_model_card(name)
        if not card:
            return None
        return Member(name, True, card.training_datasets, card.origins)

    families = trace(sorted({m.source_id for m in models if of_the_hub(m)}), read)
    pages = look_all({n for f in families.values() for n in f.members})
    for name, family in families.items():
        for n, member in family.members.items():
            member.summary, member.read = pages[n].url, pages[n].state != NOT_READ
            listed = {d.lower() for d in member.datasets}
            member.cited = [d for d in pages[n].datasets if d.lower() not in listed]
        family.settle()
        if card := cards.get(name):
            card.inherited = [(d, m.model) for m in family.members.values() if m.model != name for d in m.datasets]
            card.cited = [(d, m.model) for m in family.members.values() if not m.copy for d in m.cited]
    for m in models:
        m.family = families.get(m.source_id) if of_the_hub(m) else None
        m.training_summary = nearest(m.source_id, list(m.family.members), pages) if m.family else None


def _origins(model_id: str, declared: object, tags: list) -> dict[str, str]:
    """{model it was made from: how}. The Hub works out how, and writes it in the tags: base_model:finetune:org/name."""
    how = {}
    for tag in tags:
        parts = str(tag).split(":", 2)
        if len(parts) == 3 and parts[0] == "base_model" and parts[1] in RELATIONS:
            how[parts[2]] = parts[1]
    names = [d.get("name") if isinstance(d, dict) else d for d in (declared if isinstance(declared, list) else [declared])]
    return {n: how.get(n, "") for n in names if _validate_model_id(n) and n != model_id}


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
    origins = _origins(model_id, base_model, tags)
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
    datasets = [d for d in datasets if isinstance(d, str) and d] if isinstance(datasets, list) else []

    license_val = _license(card_data, tags)

    return HFModelCard(
        model_id=model_id,
        license=license_val,
        base_model=base_model,
        base_model_relation=base_model_relation,
        origins=origins,
        training_datasets=datasets,
        tags=tags,
        pipeline_tag=data.get("pipeline_tag"),
        library_name=data.get("library_name"),
        downloads=data.get("downloads"),
        likes=data.get("likes"),
        private=data.get("private", False),
        raw=data,
    )
