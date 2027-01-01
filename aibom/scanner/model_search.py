"""Which AI models a project uses, and which one each call to an AI receives.

Two searches that see different things are joined: the catalogue finds the names, in any language, and the paths of the code say which are in use, and
see a model loaded by a function with no name written ("resnet18(weights=...)"). Then every call is asked for its model, so that none is left out in silence."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import catalog
from .ai_traces import read
from .anywhere import _COMMENT, MENTIONED, Named, find
from .model_names import OPTION, USED, ModelUse, _Graph, _reached, build_graph, given_at
from .origins import TEST_FILE

NAMED, CHOICE, LIKELY, SETTING, UNKNOWN = "named", "choice", "likely", "setting", "unknown"
# A call to an AI, in any language: importing a library is not one
_CALLS = re.compile(r"/chat/completions\b|/v1/(?:messages|responses|embeddings|images/generations|audio/)|:(?:stream)?[gG]enerateContent\b|\.(?:chat\.)?completions\.create|\bmessages\.(?:create|stream)\("
                    r"|\bresponses\.create|\.generateContent(?:Stream)?\(|\b(?:generate|stream)(?:Text|Object)\(|\bInvokeModel|\bConverse(?:Stream)?Command|\.(?:AI|ai)\.run\(|/api/(?:generate|chat|embed\w*)\b"
                    r"|\bCreateChatCompletion|\bollama\.(?:chat|generate|embed)|\breplicate\.run|\bfal\w*\.(?:run|subscribe)")
_MAKERS = (("OpenAI", r"gpt-|chatgpt|o\d(?:-|$)|text-embedding-(?:3|ada)|dall-e|whisper-1$|tts-1|omni-|sora"), ("Anthropic", r"claude"),
           ("Google", r"gemini|gemma|imagen|veo-|text-embedding-00|embedding-001|learnlm"), ("Mistral", r"mistral|mixtral|codestral|ministral|magistral|pixtral|voxtral|devstral"),
           ("DeepSeek", r"deepseek"), ("Cohere", r"command-|embed-(?:english|multilingual|v\d)|rerank-"), ("xAI", r"grok"), ("Perplexity", r"sonar"), ("ElevenLabs", r"eleven_|scribe_"), ("Deepgram", r"nova-\d|aura-"))

_OWN = {who for who, _ in _MAKERS}              # these serve only their own models


@dataclass
class CallModel:
    """The model of a call, and how it is known."""
    file: str
    line: int
    provider: str
    state: str                                  # "named" | "choice", among several | "likely" | "setting", outside the code | "unknown"
    models: list[str] = field(default_factory=list)
    setting: str = ""

    def as_dict(self) -> dict:
        return {"file": self.file, "line": self.line, "provider": self.provider, "state": self.state, **({"models": self.models} if self.models else {}),
                **({"setting": self.setting} if self.setting else {})}


@dataclass
class Search:
    models: list[ModelUse]
    graph: _Graph


def search(project: str) -> Search:
    graph = build_graph(project)
    return Search([m for m in _join(_reached(graph), find(project)) if not _only_a_family(project, m)], graph)


_FAMILY_ALONE = re.compile(r"[a-z]+\d*(?:\.\d+)?")


@lru_cache(maxsize=2000)
def _names_programs(path: Path) -> bool:
    return re.search(r"ollama|lm.?studio|localai|llama\.cpp", read(path), re.I) is not None


def _only_a_family(project: str, m: ModelUse) -> bool:
    """"llama", "qwen2": a name of a model for Ollama. In a table of networks, or of companies, it is a family."""
    return m.level == OPTION and bool(_FAMILY_ALONE.fullmatch(m.name)) and not _names_programs(Path(project) / m.file)


def _join(followed: list[ModelUse], named: list[Named]) -> list[ModelUse]:
    out: dict[str, ModelUse] = {}
    for m in followed:
        out.setdefault(catalog.short(m.name), m)
    for n in named:
        key = catalog.short(n.name)
        if key in out:
            if out[key].level == OPTION and n.role == USED:
                out[key] = ModelUse(out[key].name if "/" in out[key].name else n.name, USED, n.file, n.line, f"{n.file}:{n.line}")
        elif n.role != MENTIONED:
            out[key] = ModelUse(n.name, USED if n.role == USED else OPTION, n.file, n.line, f"{n.file}:{n.line}" if n.role == USED else "")
    return sorted(out.values(), key=lambda m: (m.level != USED, m.file, m.line))


def maker(name: str) -> str:
    tail = catalog.short(name)
    return next((who for who, pattern in _MAKERS if re.match(pattern, tail)), "")


def could_be(names: list[str], provider: str) -> list[str]:
    """The *names* that are of the company that is called; all of them when it is not known, or serves the models of others."""
    same = [n for n in names if maker(n) == provider]
    return same or [n for n in names if not (provider in _OWN and maker(n))]


def calls_of(project: str) -> tuple[list[dict], list[tuple[str, str]]]:
    """The calls to an AI of a project, with the model of each, and the models, (name, file), those in use first: what a scan does, without the rest of it."""
    from .ai_traces import find_ai_traces
    from .llm_apis import scan_llm_apis
    found, analyzed = search(project), set()
    calls = scan_llm_apis(project, analyzed=analyzed)
    traces, _ = find_ai_traces(project)
    answers = models_of_calls(found, calls, {f: t for f, t in traces.items() if f not in analyzed})
    return [a.as_dict() for a in answers], [(m.name, m.file) for m in found.models]


def models_of_calls(found: Search, calls: list, unread: dict[str, str]) -> list[CallModel]:
    """One answer for each of the *calls* that were recognised, and for the first one of each file whose calls are not followed
    (*unread*: {file: text})."""
    by_file: dict[str, list[ModelUse]] = defaultdict(list)
    for m in found.models:
        if m.level == USED:
            by_file[m.file].append(m)
    uses: dict[str, list[int]] = defaultdict(list)
    for at in found.graph.at:
        file, _, line = at.rpartition(":")
        uses[file].append(int(line))
    # A function of the project that leads to a call is not one more call, and one that is recorded twice is still one
    once = {(c.file, c.line): c for c in calls if not getattr(c, "passes_on", False) and not TEST_FILE.search(c.file)}
    out = [_answer(found, c.file, c.line, c.provider, c.model, by_file, uses) for c in once.values()]
    covered = {c.file for c in calls}
    for file, text in unread.items():
        # Not in a comment, that only speaks of a call
        m = next((m for m in _CALLS.finditer(text) if not _COMMENT.match(text[text.rfind("\n", 0, m.start()) + 1:])), None)
        if m and file not in covered and not TEST_FILE.search(file):
            out.append(_answer(found, file, text.count("\n", 0, m.start()) + 1, "", None, by_file, uses))
    return out


def _answer(found: Search, file: str, line: int, provider: str, model: str | None, by_file: dict, uses: dict) -> CallModel:
    def answer(state: str, models: list[str] | None = None, setting: str = "") -> CallModel:
        return CallModel(file, line, provider, state, sorted(dict.fromkeys(models or [])), setting)

    def theirs(names: list[str]) -> list[str]:
        return could_be(names, provider)

    if model:
        return answer(NAMED, [model])
    near = sorted((n for n in uses.get(file, []) if abs(n - line) <= 12), key=lambda n: abs(n - line))
    settings: list[str] = []
    if near:
        names, settings = given_at(found.graph, f"{file}:{near[0]}")
        if names := theirs(list(names)):
            return answer(CHOICE if len(names) > 1 else NAMED if abs(near[0] - line) <= 2 else LIKELY, names)
    # The client may take the model where it is made, and be called somewhere else in the file
    here: dict[str, None] = {}
    for n in uses.get(file, []):
        names, more = given_at(found.graph, f"{file}:{n}")
        here |= dict.fromkeys(names)
        settings += more
    names = theirs(list(here | dict.fromkeys(m.name for m in by_file.get(file, []))))
    if not names and provider in _OWN:
        names = [m.name for m in found.models if m.level == USED and maker(m.name) == provider]
    if not names and len(used := [m.name for m in found.models if m.level == USED]) == 1:
        names = theirs(used)
    if names:
        return answer(LIKELY if len(names) == 1 else CHOICE, names)
    return answer(SETTING, setting=settings[0]) if settings else answer(UNKNOWN)
