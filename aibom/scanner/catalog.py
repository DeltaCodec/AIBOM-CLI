"""Which names are AI models: a list of those that exist, and, for one newer than the list, the way its family writes names.

"qwen4:9b" may be newer than the catalogue, but "qwen", a version, a colon and a size is how that family is written. That pattern is learned from the
catalogue itself, so a new version needs no new rule."""
from __future__ import annotations

import gzip
import json
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).parents[1] / "data" / "model_catalog.json.gz"
_WEIGHTS = re.compile(r"\.(?:gguf|ggml|onnx|tflite|safetensors|pth?|bin|mlpackage)$", re.I)
_VENDOR = re.compile(r"^(?:(?:[a-z]{2,6}\.)?(?:anthropic|amazon|meta|mistral|cohere|deepseek|qwen|openai|google|ai21|stability)\.(?=[a-z])|(?:openai|anthropic|google|groq|ollama|mistral|xai|cohere|azure|bedrock):(?=[a-z]))")
_PIECES = re.compile(r"\d+(?:\.\d+)*|[a-z]+")


@lru_cache(maxsize=1)
def _load() -> dict:
    return json.loads(gzip.decompress(_DATA.read_bytes()))


def short(name: str) -> str:
    """The name without who sells it, its tag or the ending of a file."""
    tail = _WEIGHTS.sub("", name.strip().lower().rstrip("/").rsplit("/", 1)[-1])
    return _VENDOR.sub("", tail).removesuffix(":latest").removesuffix(":free")


def _shape(name: str) -> tuple[str, ...]:
    """("qwen", "#", "#", "b") for qwen3:4b, Qwen3-4B and qwen-3.5-9b alike."""
    return tuple("#" if p[0].isdigit() else p for p in _PIECES.findall(name))


@dataclass(frozen=True)
class _Index:
    hosted: frozenset[str]
    repos: frozenset[str]
    tails: frozenset[str]
    shapes: dict[tuple, int]            # how many models start with that pattern
    words: frozenset[str]               # the words that names of models are made of
    roots: frozenset[str]               # those that names start with


@lru_cache(maxsize=1)
def _index() -> _Index:
    data = _load()
    hosted = {short(n) for n in data["hosted"]}
    tails = {short(n) for n in data["hub"]}
    shapes: Counter[tuple] = Counter()
    words: Counter[str] = Counter()
    roots: Counter[str] = Counter()
    for name in hosted | tails:
        shape = _shape(name)
        for end in range(2, len(shape) + 1):
            shapes[shape[:end]] += 1
        words.update({w for w in shape if w != "#"})
        if shape:
            roots[shape[0]] += 10 if name in hosted else 1          # a name that companies sell says more than one of the Hub
    return _Index(frozenset(hosted), frozenset(n.lower() for n in data["hub"]), frozenset(tails), dict(shapes),
                  frozenset(w for w, n in words.items() if n >= 5), frozenset(w for w, n in roots.items() if n >= 30 and len(w) > 2))


# Types of number and encodings: "int8" starts many names of converted models
_NOT_A_FAMILY = {"int", "uint", "fp", "float", "bf", "base", "utf", "sha", "md", "bit", "text", "image", "audio", "video", "version", "model", "api", "test", "my", "new", "step", "stage", "epoch", "batch", "layer", "level", "part", "phase", "page", "run", "exp", "sample", "small", "large", "medium", "tiny"}


_NOT_MODELS = {"bm25", "utf-8", "utf-16", "utf8", "sha-256", "sha256", "iso-8859-1", "latin-1", "md5", "h.264", "mp3", "mp4"}          # a formula for search, encodings
# Programs and parts of them: "claude-code", "gemini-cli", "openai-api-key"
_A_PROGRAM = {"code", "cli", "desktop", "sdk", "api", "agent", "agents", "app", "plugin", "server", "mcp", "client", "bot", "key", "proxy", "provider", "adapter", "service", "runtime", "local"}


def known(name: str) -> str:
    """How the *name* is known: "listed", "family" (a version that the catalogue does not have) or "" when it is not a model."""
    index = _index()
    tail = short(name)
    if name.lower() in index.repos:
        return "listed"
    if len(tail) < 2 or not re.search(r"[a-z]{2}", tail) or not re.fullmatch(r"[\w.:+-]+", tail):
        return ""
    shape = _shape(tail)
    if tail in _NOT_MODELS or not shape or len(shape) < 2 or shape[-1] in _A_PROGRAM and "#" not in shape or shape[0] in _NOT_A_FAMILY and "#" in shape[1:2]:
        return ""
    if tail in index.hosted or tail in index.tails:
        # "product-shot" is the name of somebody's model, and of many other things: without a number, it must be of a family
        numbered = shape[0] in index.roots and index.shapes.get((shape[0], "#"), 0) >= 5
        if "#" in shape or numbered or index.shapes.get(shape[:2], 0) >= 5:
            return "listed"
    if "#" not in shape and index.shapes.get((shape[0], "#"), 0) >= 5 and index.shapes.get(shape[:2], 0) >= 5 and all(w in index.words for w in shape):
        return "family"                                        # "bge-large", the short name of bge-large-en-v1.5
    # A family of open models that no company sells must be a large one, and say more than a number: "yolov8n"
    own = len(shape) > 2 and len(shape[0]) > 3 and index.shapes.get((shape[0], "#"), 0) >= 10
    if "#" not in shape or not own and shape[0] not in index.roots or shape[0] in _NOT_A_FAMILY or "+" in tail:
        return ""
    # A new version or size of a family: it starts as others do, and the rest are words that models use
    start = next((end for end in range(len(shape), 1, -1) if index.shapes.get(shape[:end], 0) >= 2 and "#" in shape[:end]), 0)
    return "family" if start and all(w == "#" or w in index.words for w in shape[start:]) else ""


def is_other_thing(name: str) -> bool:
    return short(name) in _NOT_MODELS


def listed_repo(name: str) -> bool:
    return name.lower() in _index().repos


def end_of(name: str) -> dict | None:
    """{date, source, next} when its maker says that the model is shut down."""
    ends = _load()["ends"]
    return ends.get(name.lower()) or ends.get(short(name))
