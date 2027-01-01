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


@lru_cache(maxsize=100_000)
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
_A_TASK = re.compile(r"(?:wav|pcm|mp3|opus|ulaw|alaw|ogg|flac|aac|webm)[-_]\d+\w*(?:_\d+)?|(?:any|text|image|video|audio|speech|voice|document|table|visual|zero|sentence)[-_](?:to[-_](?:any|text|image|video|audio|speech|voice|3d)|generation|classification|similarity|shot[-\w]*)", re.I)
# "text_embedding", "image-encoder": the parts of a network, and the names that somebody gave to a model of theirs
_PARTS = {"text", "image", "audio", "video", "patch", "time", "token", "tokens", "position", "positional", "word", "sentence", "embedding", "embeddings", "embedder", "encoder", "decoder", "model", "models", "projection",
          "projector", "head", "layer", "tokenizer", "transformer", "attention", "language", "vision", "base", "main", "input", "output", "classifier", "detector", "generator", "default", "custom", "local", "test", "my", "config"}
# Ordinary words that are also the first word of some models. With only a number after them they are anything: "code_001", "LLM08", "nova-111"
_ORDINARY = {"code", "coder", "nova", "aura", "seed", "llm", "gen", "chat", "agent", "voice", "speech", "video", "vision", "music", "robot", "math", "open", "pro", "max", "plus", "fast", "flash", "turbo",
             "ultra", "auto", "smart", "deep", "solar", "orca", "falcon", "bloom", "opt", "bark", "sora", "ray", "pixel", "cosmos", "titan", "command", "embed", "embedding", "rerank", "router"}
# QWEN3_PORT and gpt53Codex are names of variables
_VARIABLE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z]+\d+[A-Z][A-Za-z0-9]*|[a-z]+[A-Z]\w*\.\w+")
# Programs and parts of them: "claude-code", "gemini-cli", "openai-api-key"
_A_PROGRAM = {"build", "ui", "tui", "ide", "code", "cli", "desktop", "sdk", "api", "agent", "agents", "app", "plugin", "server", "mcp", "client", "bot", "key", "proxy", "provider", "adapter", "service", "runtime", "local"}


@lru_cache(maxsize=1)
def _owners() -> frozenset[str]:
    """Who publishes models: "deepseek-ai", in an address or in the name of a repository, is a company."""
    return frozenset(n.partition("/")[0].lower() for n in _load()["hub"] if "/" in n)


# The name of a class, or of the kind of a network: "Qwen2ForCausalLM", "qwen2_5_vl"
_A_CLASS = re.compile(r"\w+For(?:CausalLM|ConditionalGeneration|\w*Classification|MaskedLM|QuestionAnswering|VisionText\w*)\w*|[a-z]+\d*(?:_\d+)?_(?:vl|moe|audio|omni|v\d)(?:_(?:text|moe))?")


@lru_cache(maxsize=100_000)
def known(name: str) -> str:
    """How the *name* is known: "listed", "family" (a version that the catalogue does not have) or "" when it is not a model."""
    index = _index()
    tail = short(name)
    if name.lower() in index.repos:
        return "listed"
    if _A_CLASS.fullmatch(name) or "-" in name and not re.search(r"\d", name) and name.lower() in _owners():
        return ""
    if len(tail) < 2 or not re.search(r"[a-z]{2}", tail) or not re.fullmatch(r"[\w.:+-]+", tail):
        return ""
    shape = _shape(tail)
    if tail in _NOT_MODELS or set(shape) <= _PARTS or not shape or len(shape) < 2 or shape[-1] in _A_PROGRAM and "#" not in shape or shape[0] in _NOT_A_FAMILY and "#" in shape[1:2]:
        return ""
    if tail in index.hosted or tail in index.tails:
        # "product-shot" is the name of somebody's model, and of many other things: without a number, it must be of a family
        numbered = shape[0] in index.roots and index.shapes.get((shape[0], "#"), 0) >= 5
        if "#" in shape or numbered or index.shapes.get(shape[:2], 0) >= 5:
            return "listed"
    if _VARIABLE.fullmatch(name) or shape[0] in _ORDINARY and not any(w not in ("#", "free", "paid", "pro") and len(w) > 1 for w in shape[1:]):
        return ""
    if "#" not in shape and index.shapes.get((shape[0], "#"), 0) >= 5 and index.shapes.get(shape[:2], 0) >= 5 and all(w in index.words for w in shape):
        return "family"                                        # "bge-large", the short name of bge-large-en-v1.5
    # A family of open models that no company sells must be a large one, and say more than a number: "yolov8n"
    own = len(shape) > 2 and len(shape[0]) > 3 and index.shapes.get((shape[0], "#"), 0) >= 10
    if "#" not in shape or not own and shape[0] not in index.roots or shape[0] in _NOT_A_FAMILY or "+" in tail:
        return ""
    # A new version or size of a family: it starts as others do, and the rest are words that models use
    start = next((end for end in range(len(shape), 1, -1) if index.shapes.get(shape[:end], 0) >= 2 and "#" in shape[:end]), 0)
    return "family" if start and all(w == "#" or w in index.words for w in shape[start:]) else ""


def is_a_variable(name: str) -> bool:
    return bool(_VARIABLE.fullmatch(name))


def on_the_hub(name: str) -> bool:
    return short(name) in _index().tails


def starts_like_models(name: str) -> bool:
    """"mxbai-embed-large", "buffalo_l": short names with no number, that only a field for a model makes sure of."""
    index, shape = _index(), _shape(short(name))
    return len(shape) > 1 and "#" not in shape and (len(shape[0]) > 2 or len(shape) > 3) and (short(name) in index.tails or index.shapes.get(shape[:2], 0) >= 3)


@lru_cache(maxsize=10_000)
def is_a_whole_name(file: str) -> bool:
    """silero_vad.onnx and yamnet.onnx have no number, and are the names of known models all the same."""
    stem = re.sub(r"[_.]", "-", short(file))
    return len(stem) > 5 and stem not in _ORDINARY and stem in {re.sub(r"[_.]", "-", t) for t in _single_names()}


@lru_cache(maxsize=1)
def _single_names() -> frozenset[str]:
    return frozenset(t for t in _index().tails if "#" not in _shape(t) and len(_shape(t)) < 4)


def is_other_thing(name: str) -> bool:
    return short(name) in _NOT_MODELS or bool(_A_TASK.fullmatch(name))


def listed_repo(name: str) -> bool:
    return name.lower() in _index().repos


def end_of(name: str) -> dict | None:
    """{date, source, next} when its maker says that the model is shut down."""
    ends = _load()["ends"]
    return ends.get(name.lower()) or ends.get(short(name))
