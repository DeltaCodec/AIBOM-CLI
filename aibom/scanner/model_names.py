"""The AI models that a project uses, found by joining two things: names that look like a model, wherever they
are written (code, lists, defaults, settings files), and the places that load or call a model.

A name alone is never enough. From each place of use the search goes back through variables, parameters, fields,
lists and settings with the same identifier, and only the names it reaches are listed. The path joins identifiers
by name and not by scope, so it may join two that are unrelated: that is why the name must also look like a model.
"""
from __future__ import annotations

import ast
import json
import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import model_forms as forms
from .ai_traces import project_files, read
from .code_scanner import CodeRef
from .js_flow import _parser, _string, _text, _walk
from .origins import TEST_FILE

USED, OPTION = "used", "option"

_FAMILY = re.compile(
    r"(?:gpt-?\d|gpt-(?:4o|oss|image|realtime|audio|transcribe|live|tts)|chatgpt-|o[134](?:-(?:mini|pro|preview)[\w-]*)?$|davinci|text-(?:embedding|davinci|bison)|"
    r"dall-e|whisper-|tts-1|sora-|claude-|gemini-|gemma|embedding-0|imagen-|veo-|(?:meta-)?llama|codellama|tinyllama|"
    r"mistral|mixtral|codestral|ministral|magistral|devstral|pixtral|voxtral|qwen|qwq|qvq|deepseek|phi-?\d|command-[ar]|embed-(?:english|multilingual|v\d)|"
    r"rerank-|grok-|kimi-|moonshot-|glm-\d|chatglm|yi-\d|baichuan|internlm|falcon-|starcoder|bloom[z-]|flan-|t5-|(?:distil|ro|de|al|mo[bd]ern)?berta?[-\d]|bert-|"
    r"distil|electra-|xlm-|xlnet-|bart-|all-(?:minilm|mpnet|distilroberta)|paraphrase-|multi-qa|ms-?marco|htdemucs|bge-|gte-|(?:multilingual-)?e5-|nomic-embed|mxbai|jina-|"
    r"snowflake-arctic|voyage-|stable-(?:diffusion|video|audio|code)|sdxl|sd-turbo|sd3|flux[.-]|dreamshaper|z-image|kandinsky|segformer|sam2?[-.]|clip-vit|vit-|"
    r"blip|siglip|detr-|d-?fine-|rf-?detr|yolo|dinov|wav2vec|hubert-|parakeet|canary-|bark-|xtts|kokoro|speecht5|musicgen|minimax-|abab|ernie-|hunyuan|doubao-|sonar(?:-|$)|"
    r"nova-(?:\d|lite|pro|micro|sonic)|eleven_|aura-|scribe_|sabi[aá]|smollm|smolvlm|olmo|granite|nemotron|solar-|zephyr|vicuna|openhermes|hermes-|orca-|llava|moondream|minicpm|"
    r"titan-(?:embed|text|image)|kling-|seedance|seedream|seed3d|nano-banana|hailuo|wan-?2|ideogram|recraft|ltx-|cogvideo|pyannote|silero[_-]|yamnet|sherpa-onnx|ernie|step-\d|mimo-|lyria-|chirp-|learnlm|rubra|palm-2|lfm-?\d|shieldgemma|translategemma|prompt-guard|aya-|exaone|jamba|internvl|florence-|depth-anything|grounding-dino|openchat|starling-|dolphin-?\d|text-bison|chat-bison)",
    re.I)
# A name with no number needs more than the family: "deepseek-chat" is a model, "deepseek-response" is not
_NO_NUMBER = re.compile(r"[a-z]+(?:[-_:](?:chat|coder?|reasoner|large|small|medium|tiny|base|mini|nano|micro|latest|pro|flash|lite|turbo|max|plus|long|vl|vision|embed|embedding|"
                        r"text|instruct|preview|beta|transcribe|diarize|live|whisper|tts|mm|fast|free|image|exp|multilingual|english|uncased|cased|nemo|cn|it|audio|realtime|oss|sonic|omni|m|s|l|x|n|r|a))+(?:-v)?", re.I)
_BEDROCK = re.compile(r"(?:[a-z]{2,6}\.)?(?:anthropic|amazon|meta|mistral|cohere|deepseek|qwen|openai|google|ai21|stability)\.(?=[a-z])")
_SIZE = re.compile(r"(?:tiny|base|small|medium)(?:\.en)?|large(?:-v\d)?(?:-turbo)?|turbo")
# Names with no number at all, for a place that is known to hold a model
_BARE = re.compile(r"(?:mistral|mixtral|codellama|llama|llava|bakllava|gemma|qwen|phi|vicuna|zephyr|tinyllama|starcoder|moondream|solar|orca-mini|deepseek-coder|"
                   r"htdemucs(?:_ft|_6s)?|mdx_extra(?:_q)?|hdemucs_mmi)")
_FOLDER = re.compile(r"(?:models|data|weights|checkpoints|outputs?|runs|assets|src)/(?!(?:gemini|embedding|text-embedding|learnlm|gemma)-)")          # "models/ml-32m" is a folder; "models/gemini-2.0-flash" is not
_NOT_A_MODEL_KEY = re.compile(r"provider|vendor|backend|engine|type|kind|family|service|client|url|host|key", re.I)
_AI_CALL = re.compile(r"chat|llm|embed|creat|generat|complet|transcri|transla|agent|whisper|model|pipeline|infer|rerank|predict|invoke|ask|speech|tts|stream|parse|respon|openai|"
                      r"claude|anthropic|gemini|groq|ollama|mistral|run", re.I)
# What a library uses when the project names no model
_DEFAULTS = {"OpenAIEmbeddings": "text-embedding-ada-002", "ChatOpenAI": "gpt-3.5-turbo", "HuggingFaceEmbeddings": "sentence-transformers/all-mpnet-base-v2",
             "AudioTagging": "Cnn14"}
_SHAPE = re.compile(r"[A-Za-z@][\w.:/@+-]{1,110}")
_HUB = re.compile(r"[A-Za-z0-9][\w.-]{1,60}/[A-Za-z0-9][\w.-]{2,90}")
_NOT_A_NAME = re.compile(r"\.(?:py|[cm]?[jt]sx?|json|ya?ml|toml|md|txt|png|jpe?g|svg|gif|webp|css|html?|sh|cfg|ini|csv|log|exe|dmg|zip|gz|wav|mp3|mp4)$|://|^\.|/$|"
                         r"^(?:application|text|image|audio|video|multipart|font|model)/|^@(?!cf/)|\.\.|^[\w.]+@|::", re.I)
_CONSTANT = re.compile(r"(?:[A-Z\d]+_)*MODEL(?:_NAME|_ID)?")          # MODEL_NAME = "pinecone-sparse-english-v0"
_MODEL_WORD = re.compile(r"model|name_or_path|llm|embed|checkpoint|ckpt|repo_?id|hf_?repo|(?<![a-z])(?:gpt|stt|tts|asr)(?![a-z])", re.I)
_RELEVANT = re.compile(r"model|embed|llm|from_pretrained|ai-sdk|sentence.?transformer|@cf/|replicate|fal[-_. ]|yolo|spacy|\bTTS\b|keras|torch\.hub|insightface|deepface|ollama|whisper|generateContent|huggingface", re.I)
# The first argument of these is a model
_LOADERS = {"from_pretrained", "load_model", "SentenceTransformer", "CrossEncoder", "WhisperModel", "snapshot_download", "hf_hub_download", "InferenceClient",
            "BatchedInferencePipeline", "init_chat_model", "GenerativeModel", "YOLO", "TextEmbedding", "download_model", "get_model", "gradio_client"}
_MODEL_ARGS = {"model", "model_name", "model_id", "modelid", "modelname", "model_path", "model_name_or_path", "pretrained_model_name_or_path", "repo_id", "hf_repo",
               "path_or_hf_repo", "embedding_model", "embed_model", "llm", "llm_model", "checkpoint", "deployment_name", "azure_deployment", "engine", "embedding_model_name", "repo_or_dir"}
# Too common to carry a path from one part of a project to another
_COMMON = {"self", "cls", "str", "int", "bool", "dict", "list", "name", "value", "key", "data", "config", "settings", "args", "kwargs", "result", "response",
           "options", "props", "state", "text", "type", "status", "item", "items", "label", "error", "os", "environ", "env", "process", "get", "lower", "strip",
           "e", "i", "x", "s", "m", "k", "v", "c", "f", "n", "p", "none", "true", "false", "default", "title", "description", "path", "url", "message", "content",
           "len", "print", "format", "json", "join", "split", "index", "sorted", "set", "tuple", "any", "map", "filter", "find", "id", "from", "req", "res", "body"}
_OTHER_REPO = re.compile(r"space|data_?set", re.I)          # SPACE_REPO_ID, DATASET_REPO
# A setting with this name and a known model as its value needs no more proof: GEMINI_MODEL = "gemini-2.5-flash"
_SETTING = re.compile(r"(?:model|models|name_or_path|model_?id|model_?name|model_?(?:path|file|dir(?:_?name)?|version))$", re.I)
_WEIGHTS = re.compile(r"^.*[\\/](?=[^\\/]+\.(?:gguf|ggml|pt|pth|onnx|safetensors|tflite|bin)$)")
# These join only inside a file
_IN_FILE = {"name", "value", "default", "item", "path", "id", "size"}
_CONFIG = {".json", ".yaml", ".yml", ".toml", ".env", ".example", ".ini", ".cfg"}
_NOT_CONFIG = re.compile(r"(?:lock|package|tsconfig|composer|manifest)[^/]*\.(?:json|ya?ml|toml)$|(?:^|/)(?:locales?|i18n|messages|node_modules|docs?|examples?|\.github|\.vscode|fixtures?|public|data)/", re.I)
_NOT_PRODUCT = re.compile(r"(?:^|/)(?:docs?|examples?|benchmarks?|evals?|notebooks?)/|(?:^|/)(?:bench\w*|eval\w*)\.py$|\.(?:stories|d)\.[jt]sx?$", re.I)
_FIELDS = {"model", "modelId", "model_id", "modelName", "model_name"}
_CATALOGUE = 40           # a file with more names than this is a list of what exists, not of what the project uses
_SELLERS = {"openai", "google", "anthropic", "x-ai", "cohere", "mistralai", "deepseek", "groq", "perplexity"}
_GATEWAY = _SELLERS | {"meta-llama", "qwen", "moonshotai", "z-ai", "minimax", "nvidia", "microsoft", "amazon"}
_CODE_JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".svelte", ".vue"}
_READ = {".py", ".ipynb", ".html"} | _CODE_JS | _CONFIG


_BODY = "<body>"          # the name given to the body of a request, as a place of use


@dataclass
class ModelUse:
    name: str
    level: str                      # "used" | "option"
    file: str                       # where the name is written
    line: int
    used_at: str = ""               # file:line of a place that loads or calls it, when the path leads to one


@dataclass
class _Graph:
    sources: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))     # identifier: the ones its value comes from
    settings: list[tuple] = field(default_factory=list)                                # names that are the value of a "..._MODEL" setting
    names: dict[str, list[tuple]] = field(default_factory=lambda: defaultdict(list))   # identifier: [(model, file, line, in a list)]
    direct: list[tuple] = field(default_factory=list)                                  # (model, file, line, in a list), written at the place of use
    sinks: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))      # identifier: file:line of each use
    defined: set[str] = field(default_factory=set)
    params: dict[str, list[str]] = field(default_factory=dict)
    calls: list[tuple] = field(default_factory=list)
    sizes: dict[str, list[tuple]] = field(default_factory=lambda: defaultdict(list))   # identifier: the sizes ("base") it may hold
    hubs: dict[str, list[tuple]] = field(default_factory=lambda: defaultdict(list))    # identifier: the "owner/name" it holds, whatever it is
    loaded: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))    # the uses that can only take a model: from_pretrained(x)
    whisper_files: set[str] = field(default_factory=set)                               # those that mention Whisper
    unsure: set[str] = field(default_factory=set)                                      # the uses that may not be of AI: Note(model=x)
    whisper: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))   # the uses that take a size of Whisper


def _id(name: str) -> str:
    return name.replace("_", "").replace("-", "").lower()


def _node(name: str, file: str) -> str:
    """The identifier as a node of the graph, or "" when it is too common to follow."""
    key = _id(name)
    return f"{key}@{file}" if key in _IN_FILE else "" if key in _COMMON else key


def _split(name: str) -> str:
    """The part that names the family: "openai:gpt-4o" and "openrouter/openai/gpt-4o" are gpt-4o."""
    tail = re.sub(r"^(?:openai|anthropic|google|meta)-(?=[a-z])", "", name.rsplit("/", 1)[-1])
    head, _, rest = tail.partition(":")
    return rest if rest and re.fullmatch(r"openai|anthropic|google\w*|groq|ollama|mistral|azure\w*|bedrock\w*|vertex\w*|xai|cohere|litellm|deepseek", head) and _FAMILY.match(rest) else tail


def _plain(name: str) -> str:
    """Without the vendor that some libraries write in front: "openai:gpt-4o"."""
    vendor, _, rest = name.partition(":")
    return rest if rest and re.fullmatch(r"[a-z][a-z_-]+", vendor) and not _FAMILY.fullmatch(rest) and looks_like_model(rest) and (
        "/" in rest or _FAMILY.match(rest)) else name


def looks_like_model(text: str, hub: bool = False) -> bool:
    """*hub*: also accept any "owner/name", for a place that is known to hold a model."""
    if not text or text.endswith((":", "-", "_", "-local")) or _FOLDER.match(text) or re.match(r"O\d", text) or text.count(":") > 1 and not text.startswith(("arn:", "ft:")) or not _SHAPE.fullmatch(text) or _NOT_A_NAME.search(text):
        return False
    tail = _split(_BEDROCK.sub("", text))
    if hub and (_BARE.fullmatch(text) or re.fullmatch(r"[\w.-]+\.gguf|ggml-[\w.-]+\.bin", text) or _FAMILY.match(text) and re.search(r"\.(?:onnx|tflite)$", text) or forms.NAMED_WEIGHTS.fullmatch(text)):
        return True
    if not re.search(r"\d", tail) and "/" not in text and not _NO_NUMBER.fullmatch(tail):
        return False
    known = _FAMILY.match(tail) and (re.search(r"[\d/:-]", text) is not None) and not re.fullmatch(r"[a-z]+[-_](?:api|key|models?|service|client|provider|server|runtime|code|cli|cpp|cn|io|ai|cloud|local|agent|tool|proxy)|whisper-(?:ctranslate2|cpp|timestamped)", tail, re.I)
    return bool(known) or hub and bool(_HUB.fullmatch(text)) and bool(re.search(r"\d|-", tail))


# ── Python ────────────────────────────────────────────────────────────────────

def model_refs(project_path: str, literal: list[CodeRef]) -> list[CodeRef]:
    """The models of the project, with those written in a from_pretrained() call (*literal*) that were not reached."""
    refs = []
    loaded = {r.name.lower() for r in literal}
    for m in find_models(project_path):
        owner = m.name.partition("/")[0].lower() if _HUB.fullmatch(m.name) else ""
        # "openai/gpt-4o" is the name of a hosted model in a gateway, not a repository
        source = "huggingface" if m.name.lower() in loaded or owner and owner not in _SELLERS | {"gemini", "models", "groq", "ollama", "openrouter"} else (
            "ollama" if re.fullmatch(r"[\w.-]+:[\w.-]+", m.name) else "unknown")
        refs.append(CodeRef("model", m.name, source, m.file, m.line, m.level, m.used_at))
    known = {r.name.lower() for r in refs}
    return refs + [r for r in literal if r.name.lower() not in known]


def _python(source: str, file: str, g: _Graph) -> None:
    tree = ast.parse(source)

    def last(node: ast.AST) -> str:
        return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""

    def values(node: ast.AST | None, many: bool = False) -> Iterator[tuple]:
        """("name", text, line, in a list) and ("id", identifier) that the value of *node* may be."""
        if node is None:
            return
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                yield "name", node.value, node.lineno, many
        elif isinstance(node, ast.Name):
            yield "id", node.id
        elif isinstance(node, ast.Attribute):
            yield "id", node.attr
            if isinstance(node.value, ast.Name):           # Presets.SMALL: the names are in the class
                yield "id", node.value.id
        elif isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                yield "id", node.slice.value
            yield from (v for v in values(node.value) if v[0] == "id")
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for x in node.elts:
                yield from values(x, many or len(node.elts) > 1)
        elif isinstance(node, ast.Dict):
            for x in node.values:                          # a name as a key is a table about models: prices, limits
                yield from values(x, many or len(node.values) > 1)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)):          # FOLDER / "model.gguf"
            yield from (v for v in values(node.right, many) if v[0] == "name")
        elif isinstance(node, ast.IfExp):
            yield from values(node.body, many)
            yield from values(node.orelse, many)
        elif isinstance(node, ast.BoolOp):
            for x in node.values:
                yield from values(x, many)
        elif isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            yield from values(node.elt, many)
            for c in node.generators:
                yield from values(c.iter, many)
        elif isinstance(node, (ast.Await, ast.Starred, ast.NamedExpr, ast.FormattedValue)):
            yield from values(node.value, many)
        elif isinstance(node, ast.Call):
            yield "id", last(node.func)
            if isinstance(node.func, ast.Attribute):
                yield from (v for v in values(node.func.value) if v[0] == "id")
            for x in [*node.args, *(k.value for k in node.keywords)]:
                if isinstance(x, ast.Constant) and isinstance(x.value, str):
                    yield "name", x.value, x.lineno, many
                    if re.fullmatch(r"[A-Za-z_][\w.-]{2,60}", x.value):          # get_setting("models.chat"), os.getenv("CHAT_MODEL")
                        for part in x.value.split("."):
                            yield "id", part
                else:
                    yield from values(x, many)

    def feed(target: str, node: ast.AST | None) -> None:
        for kind, text, *rest in values(node):
            _feed(g, target, kind, text, rest, file)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                for x in t.elts if isinstance(t, ast.Tuple) else [t]:
                    if isinstance(x, ast.Subscript) and isinstance(x.slice, ast.Constant) and isinstance(x.slice.value, str):
                        feed(x.slice.value, node.value)
                    else:
                        feed(last(x), node.value)
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            feed(last(node.target), node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            for x in node.target.elts if isinstance(node.target, ast.Tuple) else [node.target]:
                feed(last(x), node.iter)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            g.defined.add(node.name)
            args = [*node.args.posonlyargs, *node.args.args]
            g.params[node.name] = [a.arg for a in args if a.arg not in ("self", "cls")]
            for a, d in [*zip(args[len(args) - len(node.args.defaults):], node.args.defaults), *zip(node.args.kwonlyargs, node.args.kw_defaults)]:
                feed(a.arg, d)
            for x in ast.walk(node):
                if isinstance(x, ast.Return):
                    feed(node.name, x.value)
        elif isinstance(node, ast.ClassDef):
            g.defined.add(node.name)
            fields = []
            for x in node.body:
                target = x.targets[0] if isinstance(x, ast.Assign) else x.target if isinstance(x, ast.AnnAssign) else None
                if target is not None and last(target):
                    fields.append(last(target))
                    if any(last(b) in ("Enum", "StrEnum") for b in node.bases):
                        for kind, text, *rest in values(x.value, True):
                            _feed(g, node.name, kind, text, rest, file)
                elif isinstance(x, ast.FunctionDef) and x.name == "__init__":
                    fields = [a.arg for a in x.args.args[1:]]
            g.params[node.name] = fields
        elif isinstance(node, ast.Call):
            name = last(node.func)
            if name in ("add_argument", "option", "Option", "Argument"):                    # parser.add_argument("--base-model", default="openai/whisper-small")
                flags = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                default = next((k.value for k in node.keywords if k.arg == "default"), None)
                if flags and default is not None:
                    feed(next((f for f in flags if f.startswith("--")), flags[0]).lstrip("-").replace("-", "_"), default)
            if any(k.arg == "repo_type" and isinstance(k.value, ast.Constant) and k.value.value in ("dataset", "space") for k in node.keywords):
                continue
            if name == "Client" and "gradio_client" in source:            # a model served as a Space
                name = "gradio_client"
            given = [("", i, a) for i, a in enumerate(node.args)] + [(k.arg or "", -1, k.value) for k in node.keywords]
            base = last(node.func.value) if isinstance(node.func, ast.Attribute) else ""
            _field(g, [x for k in node.keywords if k.arg in ("repo", "hf_repo", "repo_id") for x in values(k.value)], file)
            plain = {(key or i): a.value if isinstance(a, ast.Constant) else ... for key, i, a in given}
            if found := forms.pretrained(name, base, plain, source):
                g.direct.append((found, file, node.lineno, False))
            if (base, name) in forms.RUNNERS and given:
                _run(g, list(values(given[0][2])), file, node.lineno)
            g.calls.append((name, file, node.lineno, [(key, i, list(values(a))) for key, i, a in given], _whisper(node, last)))
        elif isinstance(node, ast.List) and any(isinstance(x, ast.Constant) and x.value in ("-m", "--model") for x in node.elts[:-1]):
            at = next(i for i, x in enumerate(node.elts) if isinstance(x, ast.Constant) and x.value in ("-m", "--model"))
            g.calls.append(("", file, node.lineno, [("model", -1, list(values(node.elts[at + 1])))], False))      # ["llama-server", "-m", FILE]
        elif isinstance(node, ast.List) and [x.value for x in node.elts[:2] if isinstance(x, ast.Constant)] in (["ollama", "run"], ["ollama", "pull"]) and len(node.elts) > 2:
            g.calls.append(("", file, node.lineno, [("model", -1, list(values(node.elts[2])))], False))
        elif isinstance(node, ast.Dict):
            keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
            for k, v in keys.items():
                if isinstance(k, str) and _id(k) not in _COMMON:
                    feed(k, v)
            _field(g, [x for k in _FIELDS & set(keys) for x in values(keys[k])], file)
            if "id" in keys and len(keys) > 1:
                _choice(g, list(values(keys["id"])), file)
            # The body of a request: {"model": x, "messages": ...}
            if "model" in keys and forms.BODY & set(keys):
                g.calls.append((_BODY, file, node.lineno, [("model", -1, list(values(keys["model"])))], False))


def _field(g: _Graph, found: list[tuple], file: str) -> None:
    """{"model": "openai/gpt-5-mini"} in the code: a field that can only be a model, with a name that looks like one."""
    for kind, text, *rest in found:
        if kind == "name" and looks_like_model(text) and "." not in text.partition("/")[0]:
            g.settings.append((_plain(text), file, *rest))


def _choice(g: _Graph, found: list[tuple], file: str) -> None:
    """[{"id": "openai/gpt-4o", "label": ...}]: the full name of a hosted model, whatever the list is called."""
    for kind, text, *rest in found:
        if kind == "name" and text.partition("/")[0] in _GATEWAY and looks_like_model(text):
            g.settings.append((text, file, rest[0], True))


def _run(g: _Graph, found: list[tuple], file: str, line: int) -> None:
    """The first argument of a service that runs models by name: replicate.run("owner/name:version")."""
    for kind, text, *rest in found:
        if kind == "name" and forms.RUN_NAME.fullmatch(text):
            g.direct.append((re.sub(r":[0-9a-f]{40,}$", "", text), file, *rest))
        elif kind == "id" and (node := _node(text, file)):
            g.sinks[node].append(f"{file}:{line}")


def _whisper(call: ast.Call, last) -> bool:
    root = call.func.value if isinstance(call.func, ast.Attribute) else call.func
    return last(call.func) in ("load_model", "WhisperModel") and "whisper" in f"{last(root)}{last(call.func)}".lower()


_HELP = re.compile(r"help|hint|placeholder|description|example|tooltip|label|docs?$|note$|message", re.I)


def _feed(g: _Graph, target: str, kind: str, text: str, rest: list, file: str) -> None:
    if not target or _HELP.search(target) or _OTHER_REPO.search(target):
        return
    node = _node(target, file) or _id(target)
    if kind == "name" and _HUB.fullmatch(text) and re.search(r"\d|[-_]", text.partition("/")[2]) and not _NOT_A_NAME.search(text) and not _FOLDER.match(text):
        g.hubs[node].append((text, file, *rest))
    if kind == "id":
        if (source := _node(text, file)) and source != node:
            g.sources[node].add(source)
    elif looks_like_model(text := _WEIGHTS.sub("", text), hub=bool(_MODEL_WORD.search(target)) and not _NOT_A_MODEL_KEY.search(target)):
        text = _plain(text)
        g.names[node].append((text, file, *rest))
        bare = _id(target) in ("model", "models", "modelid", "modelname")
        if _SETTING.search(target) and looks_like_model(text) and (not bare or Path(file).suffix in _CONFIG):
            g.settings.append((text, file, *rest))
    elif _CONSTANT.fullmatch(target) and Path(file).suffix not in _CONFIG and forms.SLUG.fullmatch(text) and not _NOT_A_NAME.search(text):
        g.names[node].append((text, file, *rest))
        g.settings.append((text, file, *rest))
    elif _SIZE.fullmatch(text) and _MODEL_WORD.search(target + "model" * ("whisper" in target.lower())):
        g.sizes[node].append((f"whisper-{text}", file, *rest))
        if _CONSTANT.fullmatch(target) and file in g.whisper_files:           # DEFAULT_MODEL = "large-v3-turbo"
            g.settings.append((f"whisper-{text}", file, *rest))


# ── JavaScript and TypeScript ─────────────────────────────────────────────────

_SDK = re.compile(r"^(?:@ai-sdk/|@openrouter/|ollama-ai-provider|@ai-toolkit|workers-ai-provider)")
_JS_LOADERS = {"getGenerativeModel", "from_pretrained", "pipeline"}


def _javascript(source: str, file: str, typescript: bool, g: _Graph) -> None:
    root = _parser(typescript).parse(source.encode()).root_node
    providers: set[str] = set()

    def last(node) -> str:
        if node is None:
            return ""
        if node.type == "member_expression":
            return _text(node.child_by_field_name("property"))
        return _text(node) if node.type in ("identifier", "property_identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern") else ""

    def values(node, many: bool = False) -> Iterator[tuple]:
        if node is None:
            return
        kind = node.type
        if kind in ("string", "template_string"):
            yield "name", _string(node), node.start_point[0] + 1, many
        elif kind in ("identifier", "shorthand_property_identifier"):
            yield "id", _text(node)
        elif kind == "member_expression":
            yield "id", last(node)
            if (o := node.child_by_field_name("object")) is not None and o.type == "identifier":
                yield "id", _text(o)
        elif kind == "subscript_expression":
            yield from (v for x in node.named_children for v in values(x) if v[0] == "id")
        elif kind == "array":
            for x in node.named_children:
                yield from values(x, many or node.named_child_count > 1)
        elif kind == "object":
            pairs = [x for x in node.named_children if x.type in ("pair", "shorthand_property_identifier", "spread_element")]
            inside = {_string(p.child_by_field_name("key")) or _text(p.child_by_field_name("key")): p.child_by_field_name("value") for p in pairs if p.type == "pair"}
            if many and ("id" in inside or "value" in inside or "model" in inside):          # [{id: "gpt-4o", label: ...}]
                yield from values(inside.get("id") or inside.get("value") or inside.get("model"), True)
            else:
                for v in inside.values():
                    yield from values(v, many or len(inside) > 1)
        elif kind in ("binary_expression", "ternary_expression"):
            operator = _text(node.child_by_field_name("operator"))
            if kind == "ternary_expression":
                yield from values(node.child_by_field_name("consequence"), many)
                yield from values(node.child_by_field_name("alternative"), many)
            elif operator in ("||", "??"):
                yield from values(node.child_by_field_name("left"), many)
                yield from values(node.child_by_field_name("right"), many)
        elif kind in ("as_expression", "satisfies_expression", "parenthesized_expression", "await_expression", "non_null_expression"):
            yield from values(node.named_children[0] if node.named_children else None, many)
        elif kind in ("call_expression", "new_expression"):
            f = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            yield "id", last(f)
            if f is not None and f.type == "member_expression" and last(f) in ("split", "map", "filter", "trim"):      # (env.MODELS || "a,b").split(",")
                yield from values(f.child_by_field_name("object"), many)
            args = node.child_by_field_name("arguments")
            for x in args.named_children if args is not None else []:
                yield from values(x, many)

    def feed(target: str, node) -> None:
        for kind, text, *rest in values(node):
            _feed(g, target, kind, text, rest, file)

    nodes = list(_walk(root))
    for node in nodes:
        if node.type == "import_statement" and _SDK.match(_string(node.child_by_field_name("source"))):
            providers |= {_text(x) for x in _walk(node) if x.type == "identifier"}
    for node in nodes:
        if node.type == "variable_declarator" and (v := node.child_by_field_name("value")) is not None and v.type in ("call_expression", "new_expression"):
            if last(v.child_by_field_name("function")) in providers:
                providers.add(_text(node.child_by_field_name("name")))
    for node in nodes:
        if node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is not None and name.type == "identifier":
                if value is not None and value.type in ("arrow_function", "function_expression"):
                    g.defined.add(_text(name))
                    g.params[_text(name)] = _parameters(value)
                feed(_text(name), value)
            elif name is not None and name.type == "object_pattern":
                for x in name.named_children:
                    if x.type == "object_assignment_pattern":                                # const {model = "gpt-4o"} = ...
                        feed(last(x.child_by_field_name("left")), x.child_by_field_name("right"))
        elif node.type == "object_assignment_pattern":
            feed(last(node.child_by_field_name("left")), node.child_by_field_name("right"))
        elif node.type == "assignment_expression":
            feed(last(node.child_by_field_name("left")), node.child_by_field_name("right"))
        elif node.type in ("public_field_definition", "field_definition"):
            feed(_text(node.child_by_field_name("name") or node.child_by_field_name("property")), node.child_by_field_name("value"))
        elif node.type in ("required_parameter", "assignment_pattern"):
            feed(last(node.child_by_field_name("pattern") or node.child_by_field_name("left")), node.child_by_field_name("value") or node.child_by_field_name("right"))
        elif node.type in ("function_declaration", "method_definition"):
            name = _text(node.child_by_field_name("name"))
            g.defined.add(name)
            g.params[name] = _parameters(node)
            for x in _walk(node):
                if x.type == "return_statement" and x.named_children:
                    feed(name, x.named_children[0])
        elif node.type == "pair":
            key = _string(node.child_by_field_name("key")) or _text(node.child_by_field_name("key"))
            if _id(key) not in _COMMON:
                feed(key, node.child_by_field_name("value"))
        elif node.type == "object":
            inside = {_string(p.child_by_field_name("key")) or _text(p.child_by_field_name("key")): p.child_by_field_name("value") for p in node.named_children if p.type == "pair"}
            keys = {*inside, *(_text(p) for p in node.named_children if p.type == "shorthand_property_identifier")}
            in_list = node.parent is not None and node.parent.type == "array" and node.parent.named_child_count > 1
            _field(g, [x for k in _FIELDS & set(inside) for x in values(inside[k], in_list)], file)
            if in_list and "id" in inside:
                _choice(g, list(values(inside["id"])), file)
            if "model" in inside and forms.BODY & keys:
                g.calls.append((_BODY, file, node.start_point[0] + 1, [("model", -1, list(values(inside["model"])))], False))
        elif node.type in ("call_expression", "new_expression"):
            f, args = node.child_by_field_name("function") or node.child_by_field_name("constructor"), node.child_by_field_name("arguments")
            if args is None or f is None:
                continue
            line, base = node.start_point[0] + 1, f
            while base.type == "member_expression":
                base = base.child_by_field_name("object")
            given = []
            for i, a in enumerate(args.named_children):
                if a.type == "object":
                    for p in a.named_children:
                        if p.type == "pair":
                            given.append((_string(p.child_by_field_name("key")) or _text(p.child_by_field_name("key")), -1, list(values(p.child_by_field_name("value")))))
                        elif p.type == "shorthand_property_identifier":
                            given.append((_text(p), -1, [("id", _text(p))]))
                else:
                    given.append(("", i, list(values(a))))
            if f.type == "member_expression" and (last(f.child_by_field_name("object")), last(f)) in forms.RUNNERS and given:
                _run(g, given[0][2], file, line)
            if _text(base) in providers and given and not given[0][0]:       # google("gemini-2.5-flash")
                given[0] = ("model", -1, given[0][2])
                g.calls.append(("", file, line, given[:1], False))
            elif last(f) in ("append", "set") and len(given) > 1 and _string(args.named_children[0]) in ("model", "model_id"):   # form.append("model", x)
                g.calls.append(("", file, line, [("model", -1, given[1][2])], False))
            elif last(f) == "pipeline" and len(given) > 1:                   # pipeline("summarization", "Xenova/distilbart")
                g.calls.append(("", file, line, [("model", -1, given[1][2])], False))
            else:
                g.calls.append((last(f), file, line, given, False))


def _parameters(node) -> list[str]:
    params = node.child_by_field_name("parameters")
    out = []
    for p in params.named_children if params is not None else []:
        x = p.child_by_field_name("pattern") or p
        out.append(_text(x) if x.type == "identifier" else "")
    return out


# ── settings files ────────────────────────────────────────────────────────────

_LINE = re.compile(r"""^\s*(?:export\s+|-\s+)?["']?([A-Za-z_][\w.-]*)["']?\s*[:=]\s*(.*?)\s*,?\s*$""")
_ITEM = re.compile(r"""^\s*(?:-\s+)?["']?([\w.:/@+-]+)["']?\s*,?\s*$""")


def _settings(text: str, file: str, g: _Graph) -> None:
    key = ""
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", ";")):
            continue
        _choice(g, [("name", x, n, True) for x in forms.named(line)], file)
        if m := _LINE.match(line):
            key, value = m[1].rsplit(".", 1)[-1], m[2].split(" #")[0].strip()
            default = re.search(r"\$\{\w+:?-([^}]*)\}", value)
            listed = value.startswith("[")
            for item in re.split(r"\s*,\s*", default[1] if default else value.strip("[]{} ")):       # "Llama3 70B" is a title
                _feed(g, key, "name", item.strip("\"'"), [n, listed], file)
        elif key and (m := _ITEM.match(line)):
            _feed(g, key, "name", m[1], [n, True], file)


# ── the whole project ─────────────────────────────────────────────────────────

def _notebook(text: str) -> str:
    cells = json.loads(text).get("cells", [])
    lines = [x for c in cells if c.get("cell_type") == "code" for x in ("".join(c.get("source", [])) + "\n").splitlines()]
    return "\n".join("" if x.lstrip().startswith(("%", "!")) else x for x in lines)


def find_models(project_path: str) -> list[ModelUse]:
    root = Path(project_path).resolve()
    g = _Graph()
    settings: list[tuple[str, str]] = []
    code: list[str] = []
    for path, rel in project_files(root, {".py", ".ipynb", ".html"} | _CODE_JS | _CONFIG | forms.OTHER_CODE | forms.COMMANDS, forms.COMMAND_FILES, forms.MODELFILE):
        config = path.suffix in _CONFIG
        if TEST_FILE.search(rel) or _NOT_PRODUCT.search(rel) or forms.OTHER_TESTS.search(rel):
            continue
        text = read(path)
        _forms(text, rel, path.suffix, g)
        if path.suffix not in _READ or config and _NOT_CONFIG.search(rel):
            continue
        if not config:
            code.append(text)
        if not _RELEVANT.search(text) or len(text) > 300 * (text.count("\n") + 1):      # a minified file is not the project's code
            continue
        try:
            if config:
                settings.append((text, rel))
            elif path.suffix in _CODE_JS | {".html"}:
                if path.suffix in (".svelte", ".vue", ".html"):
                    text = "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", text, re.S))
                _javascript(text, rel, path.suffix in (".ts", ".tsx", ".svelte", ".vue"), g)
            else:
                _python(_notebook(text) if path.suffix == ".ipynb" else text, rel, g)
        except (SyntaxError, ValueError, RecursionError):
            continue                      # reported by the scan of the calls
    for text, rel in settings:
        # Deep in the project, a settings file counts when the code names it
        name = rel.rpartition("/")[2]
        if rel.count("/") < 2 or name.startswith((".env", "docker-compose", "compose", "application", "appsettings")) or any(name in c for c in code):
            _settings(text, rel, g)
    _connect(g)
    return _reached(g)


def _forms(text: str, file: str, suffix: str, g: _Graph) -> None:
    """What needs no search: see model_forms."""
    found: list[tuple[str, int, bool]] = []           # (name, line, whether it must also look like a model)
    if suffix not in _CONFIG and "whisper" in text.lower():
        g.whisper_files.add(file)
    if suffix not in _CONFIG or suffix in (".env", ".example"):
        for kind, name, line, strict in forms.addresses(text):
            if kind == "name":
                found.append((name, line, strict))
            elif node := _node(name, file):
                g.sinks[node].append(f"{file}:{line}")
    if suffix in forms.COMMANDS or forms.COMMAND_FILES.search(file):
        found += [(n, line, False) for n, line in forms.commands(text)]
    if suffix == ".rs":
        text = re.split(r"(?m)^\s*#\[cfg\(test\)\]", text)[0]          # its tests are in the same file
    if suffix in forms.OTHER_CODE:
        found += [(n, line, True) for n, line in forms.said(text, suffix == ".properties")]
        for name, line in [*forms.listed(text), *((n, k) for n, k in forms.literals(text) if (re.search(r"\d", n) or _NO_NUMBER.fullmatch(n)) and not re.match(r"[A-Z][^/]*$|.*\.[a-z]+_", n))]:
            if looks_like_model(name):
                g.direct.append((_plain(name), file, line, True))
    if suffix in forms.OTHER_CODE | _CODE_JS | {".py"}:
        found += [(n, line, True) for n, line in forms.weights(text)]
    if suffix in (".yaml", ".yml") and not _NOT_CONFIG.search(file):
        found += [(n, line, True) for n, line in forms.flow(text) if looks_like_model(n)]
    if forms.MODELFILE.search(file):
        found += [(n, line, True) for n, line in forms.modelfile(text)]
    if suffix == ".json" and '"nodes"' in text or suffix == ".json" and '"__rl"' in text:
        try:
            found += [(n, line, True) for n, line in forms.workflow(text)]
        except (ValueError, RecursionError):
            pass
    for name, line, strict in found:
        name = _WEIGHTS.sub("", name)
        if looks_like_model(name, hub=True) or not strict and not _NOT_A_NAME.search(name):
            g.direct.append((_plain(name), file, line, False))


def _connect(g: _Graph) -> None:
    """Join the arguments of each call: to the parameters of a function of the project, or, in a library, to a use."""
    for name, file, line, given, whisper in g.calls:
        if name in ("info", "debug", "warning", "error", "exception", "log", "print"):
            continue
        inside = name in g.defined
        if name in _DEFAULTS and not inside and not any(k.lower() in _MODEL_ARGS | {"", "checkpoint_path"} for k, _, found in given if k != "checkpoint_path"):
            g.direct.append((_DEFAULTS[name], file, line, False))
        params = g.params.get(name, [])
        for key, position, found in given:
            if inside:
                target = key or (params[position] if 0 <= position < len(params) else "")
                for kind, text, *rest in found:
                    _feed(g, target, kind, text, rest, file)          # a parameter called "name" is followed only from its own file
                if name not in _LOADERS:
                    continue
            if not (key.lower() in _MODEL_ARGS or name in _LOADERS and position == 0):
                continue
            at = f"{file}:{line}"
            if name and name != _BODY and name not in _LOADERS and not _AI_CALL.search(name):
                g.unsure.add(at)
            for kind, text, *rest in found:
                if kind == "id":
                    if node := _node(text, file):
                        g.sinks[node].append(at)
                        if whisper:
                            g.whisper[node].append(at)
                        if name in ("from_pretrained", "SentenceTransformer", "CrossEncoder", "snapshot_download"):
                            g.loaded[node].append(at)
                elif whisper and _SIZE.fullmatch(text):
                    g.direct.append((f"whisper-{text}", file, *rest))
                elif looks_like_model(text := _WEIGHTS.sub("", text), hub=True) or _HUB.fullmatch(text) and not _NOT_A_NAME.search(text) and name in _LOADERS or (
                        name == _BODY and forms.SLUG.fullmatch(text) and not _NOT_A_NAME.search(text)):
                    g.direct.append((_plain(text), file, *rest))


def _back(g: _Graph, uses: dict[str, list[str]]) -> dict[str, str]:
    """{identifier: the one, at a place of use, that it leads to by the shortest path}."""
    seen, queue = {u: u for u in uses}, list(uses)
    while queue:
        for source in g.sources.get(here := queue.pop(0), ()):
            if source not in seen:
                seen[source] = seen[here]
                queue.append(source)
    return seen


def _reached(g: _Graph) -> list[ModelUse]:
    seen = _back(g, g.sinks)
    for ident in _back(g, g.whisper):
        g.names[ident] += g.sizes.get(ident, [])
    for ident in _back(g, g.loaded):
        have = {n for n, *_ in g.names[ident]}
        g.names[ident] += [x for x in g.hubs.get(ident, []) if x[0] not in have]
    per_file: dict[str, set[str]] = defaultdict(set)
    for found in [*g.names.values(), g.direct]:
        for name, file, *_ in found:
            per_file[file].add(name)
    out: dict[str, ModelUse] = {}
    together: dict[tuple, set[str]] = defaultdict(set)
    for ident, found in g.names.items():
        for name, file, *_ in found:
            together[ident, file].add(name.lower())

    def add(name: str, file: str, line: int, many: bool, at: str) -> None:
        if many and len(per_file[file]) > _CATALOGUE:
            return
        key = name.lower().removesuffix(":latest")
        use = ModelUse(name.removesuffix(":latest"), OPTION if many else USED, file, line, at)
        if key not in out or out[key].level == OPTION and not many:
            out[key] = use

    for name, file, line, many in g.direct:
        add(name, file, line, many, f"{file}:{line}")
    for ident, at in seen.items():
        for name, file, line, many in g.names.get(ident, []):
            add(name, file, line, many or len(together[ident, file]) > 2, _evidence(g, at, file, line))
    for name, file, line, many in g.settings:
        if name.lower().removesuffix(":latest") not in out:
            add(name, file, line, many or len({n for n, f, *_ in g.settings if f == file and _[0] == line}) > 1, "")
    for key in [k for k, m in out.items() if "/" not in k and any(_same(m, o) for o in out.values())]:
        del out[key]
    return sorted(out.values(), key=lambda m: (m.level != USED, m.file, m.line))


def _evidence(g: _Graph, use: str, file: str, line: int) -> str:
    uses = g.sinks[use]
    if use in ("model", "models", "modelid", "modelname", "llm") or "@" in use:
        # Every project has a "model": it joins two files only by chance, so it is evidence inside one file
        uses = [u for u in uses if u.rpartition(":")[0] == file]
    uses = [u for u in uses if u not in g.unsure] or uses
    return _nearest(file, line, uses) if uses else ""


def _nearest(file: str, line: int, uses: list[str]) -> str:
    """The use to show as evidence: in the same file, below the name if there is one, or in the closest folder.
    None when the only ones are in another language, which cannot read a variable of this file."""
    if Path(file).suffix not in _CONFIG:
        script = Path(file).suffix in _CODE_JS
        uses = [u for u in uses if (Path(u.rpartition(":")[0]).suffix in _CODE_JS) == script]
        if not uses:
            return ""
    folders = file.split("/")

    def distance(at: str) -> tuple:
        where, _, n = at.rpartition(":")
        shared = next((i for i, (a, b) in enumerate(zip(folders, where.split("/"))) if a != b), len(folders))
        return where != file, -shared, int(n) < line, abs(int(n) - line) if where == file else 0

    return min(uses, key=distance)


def _same(short: ModelUse, full: ModelUse) -> bool:
    """"qwen3-asr", the project's own word for "mlx-community/Qwen3-ASR-0.6B-8bit", next to it in the same file."""
    if "/" not in full.name or short is full:
        return False
    owner, tail = full.name.lower().split("/")[-2:]
    return tail == short.name.lower() or (
        short.file == full.file and owner not in _SELLERS and re.match(re.escape(short.name.lower()) + r"(?![\d.])", tail) is not None)
