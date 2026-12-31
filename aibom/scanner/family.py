"""The models a model was made from, and what each one says it was trained on.

A fine-tuned model usually names only the data of its own fine-tuning. Most of what it learned came from the models before it, so each one keeps
its own part here: {model: Member}, from the model of the project back to the ones that start the line.

It is what the authors wrote on Hugging Face. Nobody outside can check that it is all they used."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

GENERATIONS, MEMBERS = 8, 30
DECLARES, SILENT, NOT_READ = "declares", "silent", "not read"
ALL, PART, NONE = "all", "part", "none"
RELATIONS = ("finetune", "adapter", "merge", "quantized")
# Words that a converted file adds to the name of the original, and that say nothing of training
_NEUTRAL = re.compile(r"\d+|[a-z]\d?|imat|mtp|dynamic|hf|ud|kv|npu|ov|cpp|llama|lm|mixed|static|weighted|xl|xs|xxs")
# The Hub also says "quantized" of models that were trained again and only happen to hold converted files, so the name has to say it too
_CONVERTED = re.compile(r"(?:^|[-_.])(?:gguf|ggml|awq|gptq|exl[23]|mlx|onnx|openvino|coreml|bnb|quant\w*|imatrix|autoround|(?:nv|mx)fp4|rocmfp\w*|litert|rknn\d?|bf16|fp(?:4|8|16)|int[248]|[2-8](?:\.\d+)?-?(?:bit|bpw)|w\da\d+\w*|i?q\d\w*)(?=$|[-_.])", re.I)


def is_copy(model: str, origin: str) -> bool:
    """Whether the name of *model* is the one of *origin* and the format. Any other word, as in "-roleplay-GGUF", may be new training."""
    name = model.rpartition("/")[2]
    if not _CONVERTED.search(name):
        return False
    known = set(re.split(r"[-_./\s]+", f"{origin}/{model.rpartition('/')[0]}".lower()))
    for _ in range(2):                                         # neighbours share the mark between them
        name = _CONVERTED.sub("-", name)
    return all(w in known or _NEUTRAL.fullmatch(w) for w in re.split(r"[-_.\s]+", name.lower()) if w)


@dataclass
class Member:
    model: str
    read: bool = False
    datasets: list[str] = field(default_factory=list)          # in the field of the page made for them
    origins: dict[str, str] = field(default_factory=dict)      # {model it was made from: how, one of RELATIONS or ""}
    summary: str = ""                                           # address of its public summary of training content
    copy: bool = False                                          # the same model in another format: it was not trained again
    cited: list[str] = field(default_factory=list)             # only linked in its text, as something it was trained on

    @property
    def state(self) -> str:
        return DECLARES if self.datasets or self.cited or self.summary else SILENT if self.read else NOT_READ


@dataclass
class Family:
    members: dict[str, Member]                                  # the first is the model itself
    cut: bool = False                                           # there were more than are kept here

    def settle(self) -> None:
        """Tell the copies, once what each page says is known."""
        for m in self.members.values():
            parents = [self.members[o] for o in m.origins if o in self.members]
            converted = bool(m.origins) and all(how == "quantized" and is_copy(m.model, o) for o, how in m.origins.items())
            # A converted copy often repeats the data of the original. If it says more than the original does, that is worth keeping
            m.copy = converted and any(p.read for p in parents) and {d.lower() for d in (*m.datasets, *m.cited)} <= {d.lower() for p in parents for d in (*p.datasets, *p.cited)}

    @property
    def trained(self) -> list[Member]:
        return [m for m in self.members.values() if not m.copy]

    @property
    def verdict(self) -> str:
        states = {m.state for m in self.trained}
        return NOT_READ if states == {NOT_READ} else NONE if DECLARES not in states else ALL if states == {DECLARES} and not self.cut else PART

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, **({"cut": True} if self.cut else {}), "models": [
            {"model": m.model, "state": m.state, **({"datasets": m.datasets} if m.datasets else {}), **({"citedInText": m.cited} if m.cited else {}), **({"madeFrom": m.origins} if m.origins else {}),
             **({"summary": m.summary} if m.summary else {}), **({"copy": True} if m.copy else {})} for m in self.members.values()]}


def trace(models: Iterable[str], read: Callable[[str], Member | None]) -> dict[str, Family]:
    """The family of each model. *read* gives one member, or None when its page cannot be read. No page is read twice."""
    models, known, new = list(models), {}, set(models)
    with ThreadPoolExecutor(6) as pool:
        for _ in range(GENERATIONS):
            asked = sorted(new)
            known |= {name: found or Member(name) for name, found in zip(asked, pool.map(read, asked))}
            new = {o for name in asked for o in known[name].origins} - set(known)
            if not new:
                break
    return {name: _family(name, known) for name in models}


def _family(name: str, known: dict[str, Member]) -> Family:
    members, line, cut = {}, [name], False
    for one in line:                                            # grows while it is read: closest generations first
        if one in members:
            continue
        if one not in known or len(members) == MEMBERS:
            cut = True
            continue
        members[one] = known[one]
        line += known[one].origins
    family = Family(members, cut)
    family.settle()
    return family


_T = {
    ALL: ("Treino declarado em toda a linha: {what}", "Training declared along the whole line: {what}"),
    PART: ("Treino declarado em parte: {what}, mas {who}", "Training declared in part: {what}, but {who}"),
    NONE: ("Treino não declarado: nenhum modelo da linha lista datasets nem publica um resumo", "Training not declared: no model of the line lists datasets or publishes a summary"),
    "one": ("Treino declarado: {what}", "Training declared: {what}"),
    "alone": ("Treino não declarado: a página do modelo não lista datasets nem publica um resumo", "Training not declared: the page of the model lists no datasets and publishes no summary"),
    NOT_READ: ("Não dá para saber do treino: a página do modelo não abriu", "Nothing is known of the training: the page of the model could not be read"),
    "silent": ("{} não lista datasets", "{} lists no datasets"),
    "silents": ("{} e mais {} não listam datasets", "{} and {} more list no datasets"),
    "closed": ("a página de {} não abriu", "the page of {} could not be read"), "cut": ("a linha é maior do que a que foi lida", "the line is longer than what was read"),
}


def sentence(line: dict, lang: str) -> str:
    """The *line*, as it is in the AI-BOM, in one sentence."""
    def say(key: str, *a, **k) -> str:
        return _T[key][lang == "en"].format(*a, **k)
    trained = [m for m in line["models"] if not m.get("copy")]
    n = len({d for m in trained for d in (*m.get("datasets", []), *m.get("citedInText", []))})
    if line["verdict"] in (NONE, NOT_READ):
        return say("alone" if line["verdict"] == NONE and len(trained) == 1 else line["verdict"])
    # Who starts the line comes first: most of what a model knows was learned there
    silent = sorted((m for m in trained if m["state"] == SILENT), key=lambda m: bool(m.get("madeFrom")))
    closed = [m for m in trained if m["state"] == NOT_READ]
    who = (say("silents", silent[0]["model"], len(silent) - 1) if len(silent) > 1 else say("silent", silent[0]["model"]) if silent
           else say("closed", closed[0]["model"]) if closed else say("cut"))
    papers = len({m["summary"] for m in trained if m.get("summary")})
    named = [f"{n} dataset{'s' * (n != 1)}"] * bool(n) + [(f"{papers} public summar{'y' if papers == 1 else 'ies'}" if lang == "en" else "1 resumo público" if papers == 1 else f"{papers} resumos públicos")] * bool(papers)
    return say("one" if line["verdict"] == ALL and len(trained) == 1 else line["verdict"], what=(" and " if lang == "en" else " e ").join(named), who=who)


def _missing(line: dict, trained: list[dict]) -> tuple[int, str]:
    """How many of the line do not say what they were trained on, and whether they are silent, closed or both."""
    states = [m["state"] for m in trained if m["state"] != DECLARES]
    return len(states), "both" if len(set(states)) > 1 else states[0] if states else ""


_SHORT = {
    SILENT: (("não lista", "não listam"), ("lists none", "list none")), NOT_READ: (("não abriu", "não abriram"), ("could not be read", "could not be read")),
    "both": (("", "não dizem"), ("", "say nothing")),
}
_LONG = {
    SILENT: (("não lista datasets", "não listam datasets"), ("lists no datasets", "list no datasets")), NOT_READ: (("não abriu", "não abriram"), ("could not be read", "could not be read")),
    "both": (("", "não dizem com o que foram treinados"), ("", "do not say what they were trained on")),
}


def brief(line: dict, lang: str) -> tuple[str, str]:
    """What fits in a row of a list, and the title of its details."""
    en = lang == "en"
    trained = [m for m in line["models"] if not m.get("copy")]
    n, total = len({d for m in trained for d in (*m.get("datasets", []), *m.get("citedInText", []))}), len(trained)
    papers = len({m["summary"] for m in trained if m.get("summary")})
    paper = ("Public training summary" if en else "Resumo público do treino") if papers == 1 else f"{papers} public summaries" if en else f"{papers} resumos públicos"
    sets = f"{n} dataset{'s' * (n != 1)}"
    has = sets if not papers else paper if not n else f"{sets} {'and' if en else 'e'} {paper[0].lower() + paper[1:]}"
    if line["verdict"] == NOT_READ:
        return (("The page could not be read",) * 2 if en else ("A página não abriu",) * 2)
    if line["verdict"] == NONE:
        alone = total == 1
        return (("Lists no datasets", "The page lists no datasets" if alone else "No model of the line lists datasets") if en
                else ("Não lista datasets", "A página não lista datasets" if alone else "Nenhum modelo da origem lista datasets"))
    count, why = _missing(line, trained)
    if line["verdict"] == ALL or not count:                    # not count: the line was cut
        whole = line["verdict"] == ALL
        return has, (("The author names training data" if en else "O autor cita dados de treino") if total == 1 else
                     ("Every model of the line names training data" if en else "Todos os modelos da origem citam dados de treino") if whole else
                     ("The line is longer than what was read" if en else "A origem é maior do que a que foi lida"))
    many = count > 1
    return ((f"{has}, but {count} of {total} {_SHORT[why][1][many]}", f"{count} of the {total} models of the line {_LONG[why][1][many]}") if en
            else (f"{has}, mas {count} de {total} {_SHORT[why][0][many]}", f"{count} dos {total} modelos da origem {_LONG[why][0][many]}"))
