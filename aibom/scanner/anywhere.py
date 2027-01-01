"""The AI models named anywhere in a project, in any language.

It does not know how each language or library is written. It reads what every one of them has in common, the values: what is between quotes, what follows
the "=" or ":" of a setting, the words of a command. Those that are in the catalogue of models are models, and the line says what each is there for."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from . import catalog
from .ai_traces import read
from .origins import TEST_FILE
from .personal_data import _SKIP_DIRS

USED, OPTION, MENTIONED = "used", "option", "mentioned"

_NOT_READ = {".md", ".mdx", ".rst", ".txt", ".lock", ".svg", ".css", ".scss", ".csv", ".tsv", ".map", ".log", ".po", ".xml", ".sum", ".jsonl", ".patch", ".diff", ".arb", ".xcstrings", ".strings"}
_NOT_FILES = re.compile(r"(?:^|/)veribom-answers\.yaml$|(?:^|/)(?:package(?:-lock)?|tsconfig[\w.]*|composer|tokenizer\w*|vocab\w*|\w*CHANGELOG\w*|.*[.-]lock)\.(?:json|ya?ml)$|\.min\.\w+$|(?:^|/)(?:locales?|i18n|docs?)/", re.I)
_NOT_THE_PRODUCT = re.compile(r"(?:^|/)(?:examples?|benchmarks?|bench|evals?|evaluation|notebooks?|playwright|cypress|testdata|\w*Tests?|src/(?:test|androidTest))/|_test\.go$|Tests?\.(?:java|kt|cs|swift|php)$|_spec\.rb$|\.stories\.\w+$", re.I)
_PLAIN = {".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".example", ".properties", ".sample", ".tfvars"}      # a value needs no quotes
_COMMANDS = {".sh", ".bash", ".ps1", ".bat", ".cmd", ".mk", ".service"}
_COMMENT = re.compile(r"^\s*(?:#(?!!)|//|\*|/\*|<!--|--\s|;|\"\"\"|'''|rem\b)", re.I)
_QUOTED = re.compile(r"""(["'`])((?:(?!\1)[^\\\n]|\\.){0,400}?)\1""")
_VALUE = re.compile(r"""^\s*(?:export\s+|-\s+|ENV\s+|ARG\s+)?["']?[\w.-]*["']?\s*[:=]\s*["']?([\w@][\w.:/@+-]+)|^\s*-\s+["']?([\w@][\w.:/@+-]+)["']?\s*$|[{,]\s*\w+:\s*["']?([\w@][\w.:/@+-]+)""")
_NAME = re.compile(r"@?[A-Za-z0-9][\w.:/@+-]{1,110}")
_FILE = re.compile(r"\.(?:py|[cm]?[jt]sx?|json|ya?ml|toml|md|txt|png|jpe?g|svg|gif|webp|css|html?|sh|ps1|bat|cmd|exe|zip|gz|wav|mp3|mp4)$", re.I)

# What the line does with the name, in the words that every language uses
_COMPARES = re.compile(r"[!=]==?\s*$|(?:contains|includes|starts_?with|ends_?with|has_?(?:prefix|suffix)|equals|matches|index_?of|replace\w*|test|match|split|strip|in)\s*\(?\s*\[?\s*$|\bcase\s*$|\bin\s*\(\s*$", re.I)
_TABLE = re.compile(r"^\s*(?::(?!:)|=>|\]\s*=|\)\s*=>)")                                                      # "gpt-4o": 2.5 is a table about models
_FIELD = re.compile(r"(?:model|ckpt|modelo|llm|embed\w*|checkpoint|repo(?:_?id)?|engine|deployment)(?:_?(?:id|name|path|file|dir|slug|version))?[\"'\])]*\s*(?::\s*[\w\[\]&'| ]+=|:?=>?|:|\(|,|\|\||\?\?)\s*[^\"'`,;{}=]{0,60}(?:\bdefault\w*\s*=\s*)?$", re.I)
_PROSE = re.compile(r"placeholder|help|description|tooltip|label|example|e\.g\.|title|log(?:ger)?\.|print|console\.", re.I)


_OTHER_FIELD = re.compile(r"(?:github|git|space|dataset|user_?model|view_?model|data_?model|metric|experiment|project|schema|placeholder|template|output|run_?name)\w*[\"']?\s*[:=(]\s*$|\bhub\.(?:load|list|help)\(\s*$|^\s*(?:def|fn|func|function)\b", re.I)
# A field that can only hold a model: "repo" and "engine" are of many things
_MODEL_FIELD = re.compile(r"(?:model|llm|embed|ckpt|checkpoint|hf_|hub_)\w*[\"'\])]*[^\"'`]{0,70}$", re.I)
_SIZE = re.compile(r"(?:tiny|base|small|medium)(?:\.en)?|large(?:-v\d)?(?:-turbo)?|turbo")
_RUNS = re.compile(r"\b(?:ollama|llama-server|vllm|mlx_lm\S*|hf|huggingface-cli|fetch|curl|wget)\b", re.I)
# f"{seed:.4f}", mistral_ocr_model
_A_SOURCE_FILE = re.compile(r"/.*\.(?:py|[cm]?[jt]sx?|go|rs|java|kt|swift|c|cc|cpp|h|rb|php|cs|md|jinja2?)(?::\d+)*[.:]?$", re.I)
_A_FORMAT = re.compile(r":\.\d+[a-z]?$|(?<!\d)_(?:key|port|url|model|host|path|dir|file|config)$")
# The source of an example or of a bug, not something that the project runs: {"repository": "fluxcd/flux2"}
_A_REPOSITORY = re.compile(r"\b(?:repository|repo_?name|github\w*|homepage|issue\w*|source_?url)[\"']?\s*[:=]\s*[\"']?[\w.-]*/?$|github\.com/[^\s\"']*$", re.I)
_ABOUT_AI = re.compile(r"\b(?:llms?|AI|IA|gpt\w*|openai|anthropic|claude|gemini|ollama|hugging.?face|transformers|langchain|diffusers|embeddings?|tokenizer|tokens|inference|prompts?|chat|completions?|embed\w*|insightface|face.?recognition|pinecone|cohere|voyage\w*|deepgram|elevenlabs|replicate|runway\w*|kling\w*|whisper|speech|transcri\w+|tts|stt"
                       r"|torch\w*|tensorflow|keras|onnx\w*|yolo\w*|mlx|gguf|pretrained|finetun\w+|fine.tun\w+|neural|fal|vision|image.generation|generat\w+_(?:image|video|text))\b", re.I)
# "model_type": "qwen3" is the kind of a network; ["patch_embedding", "text_embedding"] its parts; getattr(model, "save_int8") something of an object
_A_KIND = re.compile(r"(?:class_?name|_cls|(?:reasoning|tool_?call)_?parser|artifact|model_?type|architectures?|arch)\w*[\"']?\s*(?:[:=]|==)\s*[\[(]?\s*[\"']?$", re.I)
_IN_A_LIST = re.compile(r"[\[,]\s*[\"'][\w.-]+[\"']\s*,\s*$")
_ATTRIBUTE = re.compile(r"\b(?:get|has|set|del)attr\(\s*[\w.]+\s*,\s*$")
_OPTION_OF = re.compile(r"--?(?:model|m|embed\w*)[= ]+$")
_WEIGHTS = re.compile(r"[\w./-]*[A-Za-z]{3}[\w.-]*\.(?:gguf|onnx|tflite|safetensors|pth?|bin)", re.I)
_COMMON_WEIGHTS = re.compile(r"(?!.*\.gguf$)(?!.*(?:ggml|yolo|sam|resnet)[\w-]*\d)(?:(?:model|encoder|decoder|tokenizer|best|last|final|epoch|checkpoint|ckpt|output|test|my|unet|vae|embedding|classifier|detector|adapter|lora|weights?|pytorch|\w*_?(?:best|last|final|run|exp)\d*)"
                             r"(?:[_.-].*)?\.|[^\d]*\.(?:pth?|bin|safetensors)$|.*\.bin$)", re.I)
# Without a number it is no name ("file.gguf"), a part of a model is not one, and what the project writes itself is not what it is made of
_OWN_WEIGHTS = re.compile(r"^[^\d]*$|_rank_\d|(?:model|optim|module)_states\b|(?:^|[-_])(?:encoder|decoder|joiner|predictor|vocoder|tokenizer|mmproj)\b|^(?:.*/)?(?:outputs?|runs|results|experiments|tests?)/", re.I)
_SLUG = re.compile(r"(?=[^\d]*\d)(?:[\w.-]+/)?[a-z][A-Za-z0-9]*(?:[-._:][A-Za-z0-9]+)+|[A-Za-z][\w.-]+/(?=[\w.-]*[\d-])[A-Za-z][\w.-]+")
_NOT_A_SLUG = re.compile(r"^(?:q\d|v-?\d+$|run-\d|cuda:|text/|\d)|[a-z][A-Z]\w*\.\w|(?:^|[-_/])(?:bench(?:mark)?|datasets?|data|corpus|demo|space|schema)s?$|^(?:models?|data|datasets?|weights|checkpoints|outputs?|runs|saves|merged|assets|src|\.)/|https?:|localhost|\d+\.\d+\.\d+\.\d+|\.(?:com|org|io|ai|net|dev)\b|:\d{4,5}$|^(?:your|my|the|some|test|mock|fake|dummy)[-_/]", re.I)


@dataclass
class Named:
    name: str
    role: str                   # "used" | "option" | "mentioned"
    file: str
    line: int
    how: str                    # "listed" in the catalogue | "family" | "weights" | "field"


def _files(root: Path) -> Iterator[tuple[Path, str]]:
    import os
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and (d not in {"dist", "build", ".next", "vendor"} or d == "build" and (Path(folder) / d / "__init__.py").is_file()))
        for n in sorted(names):
            path = Path(folder) / n
            rel = path.relative_to(root).as_posix()
            if path.suffix.lower() in _NOT_READ or _NOT_FILES.search(rel) or path.is_symlink():
                continue
            try:
                if not 0 < path.stat().st_size <= 2 * 1024 * 1024 or b"\0" in path.open("rb").read(2048).replace(b"\0", b"", 0) and path.suffix.lower() not in (".ps1", ".txt"):
                    continue
            except OSError:
                continue
            yield path, rel


def _values(line: str, plain: bool, command: bool) -> Iterator[tuple[int, int, str]]:
    """(start, end, text) for each value of the line."""
    if command or plain and _RUNS.search(line):
        yield 0, len(line), line
        return
    quoted = False
    for m in _QUOTED.finditer(line):
        quoted = True
        yield m.start(2), m.end(2), m[2]
    if plain and not quoted:
        for m in _VALUE.finditer(line):
            at = next(i for i in (1, 2, 3) if m[i])
            yield m.start(at), m.end(at), m[at]


@lru_cache(maxsize=50_000)
def _names(text: str) -> tuple[tuple[str, int, int], ...]:
    return tuple(_names_in(text))


def _names_in(text: str) -> Iterator[tuple[str, int, int]]:
    """(name, start, end) of what may be a model in a value: all of it, or a part of an address, a command or a file path."""
    if _NAME.fullmatch(text) and not _FILE.search(text) and "://" not in text:
        yield text, 0, len(text)
        if "/" not in text:
            return
    # "ultralytics" of "ultralytics/yolov5" is who owns it, not a model
    owner = text.partition("/")[0] if text.count("/") == 1 and _NAME.fullmatch(text) else ""
    for m in re.finditer(r"[^?&=\s,;|\"'`(){}\[\]\\<>$]+", text):
        if _A_SOURCE_FILE.search(m[0]):                    # vllm/models/deepseek_v41/attention.py:14
            continue
        at, before = m.start(), ""
        for piece in m[0].split("/"):
            if piece.isalpha() and not _SIZE.fullmatch(piece) and not (before and catalog.listed_repo(f"{before}/{piece}")):                    # one word is never the name of a model
                at, before = at + len(piece) + 1, piece
                continue
            name = piece
            if ":" in piece:
                name = re.sub(r"^[A-Z][A-Z0-9_]+:-?", "", piece)                # ${CHAT_MODEL:gpt-4o}
                name = re.sub(r":(?:stream)?(?:generateContent|embedContent|predict)\w*$", "", name, flags=re.I)
            name = name.rstrip(".:")
            if _NAME.fullmatch(name) and not _FILE.search(name) and not (owner and name == owner and at == 0):
                pair = f"{before}/{name}"
                skipped = piece.find(name)
                yield (pair, at - len(before) - 1, at + len(name)) if before and catalog.listed_repo(pair) else (name, at + skipped, at + skipped + len(name))
            at, before = at + len(piece) + 1, piece


def _how(name: str, before: str, whole: bool) -> str:
    """Why *name* is a model: the catalogue says so, it is a file of weights, or it is the value of a field that can only hold one."""
    how = _by_itself(name)
    if how != "field":
        return how
    if _IN_A_LIST.search(before) or _ATTRIBUTE.search(before):
        return ""
    return how if whole and _FIELD.search(before) and _MODEL_FIELD.search(before) and not _OTHER_FIELD.search(before) else ""


@lru_cache(maxsize=100_000)
def _by_itself(name: str) -> str:
    """What the name says without its place; "field" when only the place can tell."""
    if name.endswith(("-", "_")) or _A_FORMAT.search(name) or catalog.is_other_thing(name):                     # "claude-3-" is the start of many
        return ""
    if how := catalog.known(name):
        return how
    if _WEIGHTS.fullmatch(name) and not _COMMON_WEIGHTS.match(name.rsplit("/", 1)[-1]) and not (_OWN_WEIGHTS.search(name) and not catalog.is_a_whole_name(name)):
        return "weights"
    return "field" if (_SLUG.fullmatch(name) or catalog.starts_like_models(name)) and not _NOT_A_SLUG.search(name) else ""


# if any(tag in model for tag in ("gemma-4", "qwen3")), ["gpt-4o", "o3"].includes(model)
_ONE_OF = re.compile(r"\bin\s*[(\[{][^)\]}]*$|\b(?:contains|includes|matches|starts_?with|ends_?with|has_?(?:prefix|suffix))\w*\s*\([^)]*$|\b(?:echo|printf|Write-Host)\b[^;&|]*$", re.I)
_IS_ONE_OF = re.compile(r"^[^\]]*\]\s*\.(?:includes|some|find|indexOf|contains)\b|^[\"'`]?\s+(?:not\s+)?in\s+\w")          # "gemma" not in name

# Written by the project itself, and the beginnings of names that a program compares with
_NOT_A_CHOICE = re.compile(r"(?:prefix|suffix)\w*[\"']?\s*(?::[^=]*)?[:=]\s*[\w.]*[(\[{]*[^)\]}]*$|\b(?:torch\.save|save_pretrained|joblib\.dump|write_text|save_model|save_weights)\s*\(.*$", re.I)


def _role(before: str, after: str, neighbours: int, sentence: bool, key: bool) -> str:
    if _A_KIND.search(before) or _A_REPOSITORY.search(before) or _ONE_OF.search(before) or _IS_ONE_OF.match(after) or _NOT_A_CHOICE.search(before):
        return MENTIONED
    if _COMPARES.search(before) or key or _PROSE.search(before[-40:]):
        return MENTIONED
    if _RUNS.search(before[-60:]):
        return USED
    if neighbours > 2:
        return OPTION
    if _FIELD.search(before):
        return USED
    return MENTIONED if sentence else OPTION


def find(project: str | Path) -> list[Named]:
    root = Path(project).resolve()
    best: dict[str, Named] = {}
    order = {USED: 0, OPTION: 1, MENTIONED: 2}
    for path, rel in _files(root):
        if TEST_FILE.search(rel) or "testdata/" in rel:
            continue
        plain = path.suffix.lower() in _PLAIN or path.name.startswith((".env", "Modelfile"))
        command = path.suffix.lower() in _COMMANDS or path.name.startswith(("Dockerfile", "Makefile", "Procfile", "Modelfile"))
        found: list[tuple[int, str, str, str, str, bool]] = []          # (line, name, what is before it, what is after it, how, in a sentence)
        text_of = read(path)
        if path.suffix == ".rs":
            text_of = re.split(r"(?m)^\s*#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{", text_of)[0]          # its tests are in the same file
        whisper = "whisper" in text_of.lower()
        ai = bool(_ABOUT_AI.search(text_of))
        for n, line in enumerate(text_of.splitlines(), 1):
            if len(line) > 100_000 or _COMMENT.match(line) or not re.search(r"[a-z]{2}", line, re.I):
                continue
            for start, _, text in _values(line, plain, command):
                if text.isalpha() and not _SIZE.fullmatch(text):
                    continue
                for name, a, b in _names(text):
                    before = line[max(0, start + a - 160):start + a]
                    before = re.sub(r"(?<=[\"'`])[\w.-]+/$", "", before).rstrip("\"'`\\")          # model: "anthropic/claude…"
                    if whisper and _SIZE.fullmatch(name) and _FIELD.search(before):          # WhisperModel(model="small")
                        name, how = f"whisper-{name}", "listed"
                    else:
                        how = _how(name, before, len(name) == len(text))
                    if how == "field" and not ai and not catalog.on_the_hub(name):                      # "model" is also of cars, circuits and printers
                        how = ""
                    if how:
                        # Words around it, that are not a list, a command or an address: it is written for people to read
                        # A name in quotes of its own is code inside a text, as in the workflows of n8n
                        quoted = re.search(r"[\"'](?:[\w.-]+/)*$", text[:a])
                        words = not quoted and len(text.split()) > 3 and not command and not _RUNS.search(text) and "://" not in text[max(0, a - 80):a] and not _OPTION_OF.search(text[:a])
                        sentence = words and not re.fullmatch(r"[\w.:/@+-]+(?:\s*[,|]\s*[\w.:/@+-]+)+", text.strip()) or bool(re.search(r"\w,? \w+,? $", text[:a]) or re.match(r"[,.)]* \w+ \w", text[b:]))
                        found.append((n, name, before, line[start + b:start + b + 60], how, sentence))
        for n, name, before, after, how, sentence in found:
            around = len({catalog.short(f[1]) for f in found if abs(f[0] - n) <= 2})
            closed = after[:1] in "\"'`"
            rest = after.lstrip("\"'`") if closed else after
            role = _role(before, rest, around, sentence, key=closed and bool(_TABLE.match(rest)))
            if role == USED and _NOT_THE_PRODUCT.search(rel):
                role = MENTIONED
            key = catalog.short(name)
            use = Named(name.removesuffix(":latest"), role, rel, n, how)
            if key not in best or order[role] < order[best[key].role]:
                best[key] = use
    return sorted(best.values(), key=lambda m: (order[m.role], m.file, m.line))
