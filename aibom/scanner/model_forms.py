"""Ways of naming a model that need no search for where the name goes: the form itself says that it is used.

The address of a provider (".../models/gemini-2.0-flash:generateContent"), a command ("ollama pull llama3.2"), the node of a
workflow, and, in the languages that are not read as code, a setting or argument called "model"."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator

# The languages where only the text is read
OTHER_CODE = {".go", ".java", ".kt", ".kts", ".dart", ".swift", ".cs", ".rs", ".php", ".rb", ".scala", ".ex", ".exs", ".properties"}
COMMANDS = {".sh", ".ps1", ".bat", ".cmd"}
COMMAND_FILES = re.compile(r"(?:^|/)(?:[\w.-]*Dockerfile[\w.-]*|Makefile|Procfile|entrypoint)$|(?:^|/)(?:docker-)?compose[\w.-]*\.ya?ml$", re.I)
MODELFILE = re.compile(r"(?:^|/)[\w-]*\.?Modelfile[\w.-]*$")
OTHER_TESTS = re.compile(r"_test\.go$|(?:^|/)src/(?:test|androidTest)/|Tests?\.(?:java|kt|cs|swift|php)$|_spec\.rb$")

_NAME = r"[\w@][\w.@/-]*"
# (address, whether the name must also look like a model)
_ADDRESSES = [
    (re.compile(rf"/(?:publishers/google/)?models/({_NAME}|\$?\{{+[^}}\n]*\}}+):(?:(?:stream)?[gG]enerateContent|(?:batch)?[eE]mbedContents?|predict(?:LongRunning)?|countTokens|bidiGenerateContent)\b"), False),
    (re.compile(r"(?:api-inference|router)\.huggingface\.co/(?:hf-inference/)?(?:models|pipeline/[\w-]+)/([\w.-]+/[\w.-]+|\$?\{+[^}\n]*\}+)"), False),
    (re.compile(r"//huggingface\.co/(?!(?:datasets|spaces|docs|blog|papers|api|models)/)([\w.-]+/[\w.-]+)/resolve/"), False),
    (re.compile(r"(?:queue\.|ws\.)?fal\.run/(fal-ai/[\w./-]*\w)"), False),
    (re.compile(r"api\.replicate\.com/v1/models/([\w.-]+/[\w.-]+)/predictions"), False),
    (re.compile(r"(?:wss?|https?)://(?:api|streaming|[\w-]+\.api)\.[^\s\"'`<>]*[?&]model(?:_id)?=([\w./-]+|\$?\{+[^}\n]*\}+)"), False),
    (re.compile(rf"/openai/deployments/({_NAME}|\$?\{{+[^}}\n]*\}}+)/(?:chat|embeddings|completions|images|audio)"), True),
    (re.compile(r"/client/v4/accounts/[^\s\"'`]+/ai/run/(@cf/[\w./-]+\w)"), False),
]
_COMMAND = re.compile(
    r"\bollama[\"',\s]+(?:pull|run)[\"',\s]+([A-Za-z][\w./-]*(?::[\w.-]+)?)|\b(?:huggingface-cli|hf)\s+download\s+(?:--?[\w-]+(?:[ =]\S+)?\s+)*([\w.-]+/[\w.-]+)"
    r"|\b(?:vllm\s+serve|text-generation-launcher|llama-server|mlx_lm\.server|vllm\.entrypoints\S*|sglang\.launch_server)\b.*?(?:--model(?:-id|-path)?[ =]|serve\s+)([\w.-]+/[\w.-]+)")
_COMMENT = re.compile(r"^\s*(?:#(?!!)|//|\*|/\*|--|;|<!--|rem\b)", re.I)
_SAID = re.compile(
    r"""(?:^|[^\w])[\w.]*(?:model|Model|MODEL|llm|LLM)(?:_?[iI][dD]|_?[nN]ame|_ID|_NAME|_?[vV]ersion)?(?:["'`]\s*,|["'`\]]{0,2}\s*(?::\s*(?:String|string)\s*=|:?=>?|:|\())\s*(?:model\s*:\s*)?["'`]([\w@][\w.:/@+-]*)["'`]""")
_PROPERTY = re.compile(r"^[\w.-]*model(?:[._-]?(?:id|name))?\s*=\s*(\S+)\s*$", re.I)
_WEIGHTS = re.compile(r"""["'`]((?:[\w.-]+/)*[\w.-]*[A-Za-z][\w.-]*-[\w.-]+\.gguf|(?:[\w.-]+/)*ggml-[\w.-]+\.bin|(?:[\w.-]+/)*[A-Za-z][\w.-]*\.(?:onnx|tflite))["'`]""")
_PLACEHOLDER = re.compile(r"^(?:your|my|the|some|model|owner|user|org|name|xxx+)(?:$|[-_/])|/(?:model|name|repo)$", re.I)
_MODEL_KEYS = {"model", "modelid", "model_id", "modelname", "model_name"}


def _inside(name: str) -> str:
    """The identifier of an interpolated name: ${this.model} and {MODEL} give "model" and "MODEL"; "" for what is not one."""
    m = re.fullmatch(r"\$?\{+\s*(?:encodeURIComponent\()?(?:[\w$]+(?:\(\))?\??\.)*([A-Za-z_$][\w$]*)\)?\s*\}+", name)
    return m[1] if m else ""


def addresses(text: str) -> Iterator[tuple[str, str, int, bool]]:
    """("name" or "id", text, line, whether a name must also look like a model) for each provider address."""
    for pattern, strict in _ADDRESSES:
        for m in pattern.finditer(text):
            start = text.rfind("\n", 0, m.start()) + 1
            if _COMMENT.match(text[start:m.start()]):
                continue
            line = text.count("\n", 0, m.start()) + 1
            if "{" in m[1]:
                if name := _inside(m[1]):
                    yield "id", name, line, strict
            elif not _PLACEHOLDER.search(m[1]):
                yield "name", m[1].removeprefix("models/"), line, strict


def commands(text: str) -> Iterator[tuple[str, int]]:
    for n, line in enumerate(text.splitlines(), 1):
        if not _COMMENT.match(line) and not re.search(r"\b(?:echo|printf|Write-Host)\b[^&;|]*\bollama\b", line):          # a tip for the reader
            for m in _COMMAND.finditer(line):
                name = m[1] or m[2] or m[3]
                if not _PLACEHOLDER.search(name):
                    yield name, n


def modelfile(text: str) -> Iterator[tuple[str, int]]:
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"^FROM\s+(\S+)", line, re.I):
            yield m[1], n


def said(text: str, properties: bool = False) -> Iterator[tuple[str, int]]:
    """What a setting, a field or an argument called "model" holds, in a language that is not read as code."""
    for n, line in enumerate(text.splitlines(), 1):
        if _COMMENT.match(line) or len(line) > 1000:
            continue
        if properties and (m := _PROPERTY.match(line)):
            yield m[1], n
        for m in _SAID.finditer(line):
            yield m[1], n


def weights(text: str) -> Iterator[tuple[str, int]]:
    """The files of weights that a text names: "Qwen3-Coder-30B-Instruct-Q4_K_M.gguf"."""
    for m in _WEIGHTS.finditer(text):
        if not _COMMENT.match(text[text.rfind("\n", 0, m.start()) + 1:m.start()]):
            yield m[1], text.count("\n", 0, m.start()) + 1


_LIST = re.compile(r"""models?\w*\s*(?:=>|:=|[=:(])[^\[{]*(?:[\w<>\[\]?*&\s]*)[\[{(]\s*(?://.*)?$|[mM]odels?\w*\s*(?:=>|:=|[=:])[^"'\n]*[\[{(]""", re.I)
_LITERAL = re.compile(r"""["']([\w@][\w.:/@+-]*)["'](?!\s*(?::|=>))""")


def listed(text: str) -> Iterator[tuple[str, int]]:
    """The names in a list called "models", in a language that is not read as code: what can be chosen. The keys of a table are not."""
    left = 0
    for n, line in enumerate(text.splitlines(), 1):
        if _COMMENT.match(line) or len(line) > 1000:
            continue
        start = 0
        if not left:
            if not (m := _LIST.search(line)):
                continue
            start, left = m.start(), 60
        for m in _LITERAL.finditer(line, start):
            yield m[1], n
        left -= 1
        if re.search(r"[\])}]\s*[;,)]?\s*$", line) and not re.search(r"[\[({][^\])}]*$", line):
            left = 0


# What compares or cuts a name says nothing of its use: id.hasPrefix("claude-3")
_COMPARED = re.compile(r"contains|(?:starts|ends)_?with|has_?(?:prefix|suffix)|==|!=|equals|assert|replac|regex|match|\bcase\b|strip|trim|placeholder|e\.g\.|example", re.I)


def literals(text: str) -> Iterator[tuple[str, int]]:
    """Every name written as a value, in a language that is not read as code: where it goes is not known, so it is only a possible choice."""
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) <= 1000 and not _COMMENT.match(line) and not _COMPARED.search(line):
            for m in _LITERAL.finditer(line):
                yield m[1], n


# yunet_2023mar.onnx names a model; model.onnx, encoder.onnx or best.pt do not
NAMED_WEIGHTS = re.compile(r"(?!(?:model|encoder|decoder|tokenizer|best|last|final|epoch|checkpoint|ckpt|output|test|my|unet|vae|embedding|classifier|detector)s?(?:[_-]?(?:v?\d+|fp?16|int8|uint8|quant\w*|q\d))*\.)"
                           r"(?=[^.]*[A-Za-z]{3})(?=[^.]*\d)[\w.-]+\.(?:onnx|tflite)", re.I)


_NAMED = re.compile(r"""["'](?:name|id)["']\s*:\s*["']([\w-]+/[\w][\w.:-]*)["']""")


def named(line: str) -> list[str]:
    """{"name": "openai/gpt-oss-120b", ...} in a settings file."""
    return _NAMED.findall(line)


_FLOW = re.compile(r"""[{,]\s*["']?(?:ollama|model|model_?id|model_?name)["']?\s*:\s*["']?([\w@][\w.:/@+-]*)""", re.I)


def flow(text: str) -> Iterator[tuple[str, int]]:
    """{ollama: "qwen3:4b", size_gb: 2.6} in a YAML file."""
    for n, line in enumerate(text.splitlines(), 1):
        if not _COMMENT.match(line):
            for m in _FLOW.finditer(line):
                yield m[1], n


def workflow(text: str) -> Iterator[tuple[str, int]]:
    """The models of an n8n workflow, which is itself the program: {"name": "model", "value": x} and {"model": {"value": x}}."""
    found: list[str] = []

    def walk(x: object) -> None:
        if isinstance(x, list):
            for y in x:
                walk(y)
        elif isinstance(x, dict):
            if str(x.get("name", "")).lower() in _MODEL_KEYS and isinstance(x.get("value"), str):
                found.append(x["value"])
            for key, y in x.items():
                if key.lower() in _MODEL_KEYS and (v := y.get("value") if isinstance(y, dict) else y) and isinstance(v, str):
                    found.append(v)
                elif key.lower() in ("jsonbody", "body") and isinstance(y, str):
                    found.extend(re.findall(r'"model"\s*:\s*"([^"{}]+)"', y))
                elif key in ("jsCode", "functionCode", "pythonCode") and isinstance(y, str):
                    found.extend(re.findall(r"""\bmodel["']?\s*[:=]\s*["']([\w./:@-]+)["']""", y, re.I))
                walk(y)
    document = json.loads(text)
    if isinstance(document, dict) and isinstance(document.get("nodes"), list) and "connections" in document or '"n8n-nodes' in text or '"__rl"' in text:
        walk(document)
    lines = text.splitlines()
    for name in dict.fromkeys(found):
        yield name.removeprefix("=").removeprefix("models/"), next((n for n, line in enumerate(lines, 1) if name in line or json.dumps(name)[1:-1] in line), 1)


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
    if "deepface" in source.lower() and isinstance(given.get("model_name"), str) and FACES.fullmatch(given["model_name"]):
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
