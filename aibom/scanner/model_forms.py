"""The calls that name a model by themselves, and the variables that go to the address of a provider.

The names written in a project are found by the catalogue (see anywhere.py). Here is only what it cannot see: a function that loads a model with trained
weights ("resnet18(weights=...)"), and the places where a variable is used as a model."""
from __future__ import annotations

import re
from collections.abc import Iterator

_VARIABLE = r"(\$?\{+[^}\n]*\}+)"
_ADDRESSES = [
    re.compile(rf"/models/{_VARIABLE}:(?:(?:stream)?[gG]enerateContent|(?:batch)?[eE]mbedContents?|predict(?:LongRunning)?|countTokens|bidiGenerateContent)\b"),
    re.compile(rf"(?:api-inference|router)\.huggingface\.co/(?:hf-inference/)?(?:models|pipeline/[\w-]+)/{_VARIABLE}"),
    re.compile(rf"[?&]model(?:_id)?={_VARIABLE}"),
    re.compile(rf"/openai/deployments/{_VARIABLE}/(?:chat|embeddings|completions|images|audio)"),
]


def _inside(name: str) -> str:
    """The identifier of an interpolated name: ${this.model} and {MODEL} give "model" and "MODEL"; "" for what is not one."""
    m = re.fullmatch(r"\$?\{+\s*(?:encodeURIComponent\()?(?:[\w$]+(?:\(\))?\??\.)*([A-Za-z_$][\w$]*)\)?\s*\}+", name)
    return m[1] if m else ""


def addresses(text: str) -> Iterator[tuple[str, int]]:
    """(variable, line) for each one that goes to the address of a provider."""
    for pattern in _ADDRESSES:
        for m in pattern.finditer(text):
            if name := _inside(m[1]):
                yield name, text.count("\n", 0, m.start()) + 1


# ── libraries whose call names a model with trained weights ───────────────────

_KERAS = re.compile(r"(?:ResNet|VGG|MobileNet|EfficientNet|Inception|Xception|DenseNet|NASNet|ConvNeXt)\w*")
_TORCHVISION = re.compile(r"(?:resnet|resnext|wide_resnet|vgg|mobilenet|efficientnet|densenet|inception|googlenet|squeezenet|alexnet|shufflenet|mnasnet|regnet|convnext|vit_|swin_|maxvit|"
                          r"fasterrcnn|maskrcnn|retinanet|ssd|fcos|deeplab|fcn_|keypointrcnn|r3d_|raft_)\w*")
FACES = re.compile(r"VGG-Face|Facenet(?:512)?|OpenFace|DeepFace|DeepID|ArcFace|Dlib|SFace|GhostFaceNet|Buffalo_L|buffalo_\w+|antelopev2")
SPACY = re.compile(r"[a-z]{2,3}_(?:core|dep|ent|sent)_\w+")


def pretrained(name: str, base: str, given: dict, source: str) -> str:
    """The model that a call of a vision or language library loads with trained weights, or "".
    *given*: {argument or position: its constant, or ... for anything else}."""
    trained = given.get("pretrained") is True or given.get("weights") not in (None, False)
    first = given.get(0)
    if "keras" in source and _KERAS.fullmatch(name) and (given["weights"] if "weights" in given else ...) is not None:
        return name
    if "torchvision" in source and _TORCHVISION.fullmatch(name) and base not in ("self",) and (trained or first is True):
        return name
    if name == "create_model" and base == "timm" and isinstance(first or given.get("model_name"), str) and (given.get("pretrained") in (True, ...) or given.get(1) is True):
        return first or given["model_name"]
    if name in ("load", "download") and base in ("spacy", "cli") and isinstance(first, str) and SPACY.fullmatch(first):
        return first
    if name == "load" and base == "hub" and isinstance(given.get(1) or given.get("model"), str) and isinstance(first or given.get("repo_or_dir"), str):
        return given.get(1) or given["model"]
    if name == "TTS" and isinstance(first or given.get("model_name"), str) and "/" in (first or given["model_name"]):
        return first or given["model_name"]
    if name == "FaceAnalysis" and isinstance(given.get("name"), str):
        return given["name"]
    if isinstance(given.get("model_name"), str) and FACES.fullmatch(given["model_name"]):
        return given["model_name"]
    return ""


# replicate.run("owner/name:version"), fal.subscribe("fal-ai/flux/dev"), env.AI.run("@cf/meta/llama-3.1-8b-instruct")
RUNNERS = {("replicate", "run"), ("replicate", "stream"), ("replicate", "async_run"), ("fal", "subscribe"), ("fal", "run"), ("fal", "stream"), ("queue", "submit"),
           ("fal_client", "subscribe"), ("fal_client", "run"), ("fal_client", "submit"), ("fal_client", "stream"), ("fal_client", "subscribe_async"),
           ("fal_client", "run_async"), ("fal_client", "submit_async"), ("AI", "run"), ("ai", "run")}
RUN_NAME = re.compile(r"@?[\w.-]+(?:/[\w.-]+)+(?::[0-9a-f]{40,})?")
# The body of a request: {"model": x} next to one of these says that x is a model, even one that nobody has heard of
BODY = {"messages", "prompt", "input", "contents", "system", "image_url", "image", "images", "video_url", "audio_url", "duration", "resolution", "aspect_ratio", "temperature",
        "max_tokens", "voice", "query", "documents", "negative_prompt", "response_format", "stream", "text", "tools", "size", "quality"}
SLUG = re.compile(r"(?=[^\d]*\d)(?:[\w.-]+/)?[a-z][a-z0-9]*(?:[-._:][a-z0-9]+)+")
