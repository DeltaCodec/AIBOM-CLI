"""What the code does not say about a call to an AI, answered once and kept in the project.

The answers live in veribom-answers.yaml, to be reviewed and saved with the code. Each one belongs to the text of its call and not to a line number: it follows
the call when it moves, and is asked again when it changes. A person's answer counts. One from an assistant is a suggestion, until a person accepts it."""
from __future__ import annotations

import hashlib
import os
import re
from datetime import date
from pathlib import Path

import yaml

from aibom.safe import write
from aibom.scanner.ai_traces import read

FILE = "veribom-answers.yaml"
PERSON, CLAUDE = "person", "claude"
ANSWERED, SUGGESTED, NOT_AI = "answered", "suggested", "not_ai"
OPEN = ("unknown", "setting", SUGGESTED)                    # what is asked
_MODEL = re.compile(r"[\w@][\w.:/@+-]{0,119}")
_HEADER = "# What veribom could not read in the code, answered by hand. Keep this file with the project: `veribom ask` writes it.\n"


class BadAnswer(ValueError):
    pass


def load(project: Path, issues: list[str] | None = None) -> dict[str, dict]:
    """{id of the call: answer}. What cannot be read is said in *issues*, and does not count."""
    path = project / FILE
    if not path.is_file():
        return {}
    try:
        rows = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("answers", [])
        found = {str(r["id"]): r for r in rows if _is_valid(r)}
    except (OSError, ValueError, AttributeError, TypeError, yaml.YAMLError):
        rows, found = [None], {}
    if len(found) < len(rows) and issues is not None:
        issues.append(f"{FILE}: {len(rows) - len(found)} answer(s) could not be read, and were not used")
    return found


def _is_valid(row: object) -> bool:
    if not isinstance(row, dict) or not isinstance(row.get("id"), str) or row.get("by") not in (PERSON, CLAUDE):
        return False
    models = row.get("models", [])
    return isinstance(models, list) and all(isinstance(m, str) and _MODEL.fullmatch(m) for m in models) and (bool(models) or row.get("not_ai") is True or row.get("varies") is True)


def save(project: Path, call: dict, *, by: str, models: tuple[str, ...] = (), not_ai: bool = False, varies: bool = False, why: str = "") -> dict:
    """Keep the answer to one *call*. An assistant never writes over what a person said."""
    models = tuple(dict.fromkeys(m.strip() for m in models if m.strip()))
    if bad := next((m for m in models if not _MODEL.fullmatch(m)), None):
        raise BadAnswer(f"{bad!r} is not the name of a model")
    if not (models or not_ai or varies) or not_ai and (models or varies):
        raise BadAnswer("say which model it is, that it varies, or that it is not a call to an AI")
    issues: list[str] = []
    answers = load(project, issues)
    if issues:
        raise BadAnswer(f"{FILE} has something that could not be read; fix it first, so that nothing is lost")
    if by == CLAUDE and answers.get(call["id"], {}).get("by") == PERSON:
        raise BadAnswer("a person already answered this one")
    answers[call["id"]] = {"id": call["id"], "file": call["file"], "code": call_text(project, call["file"], call["line"]).splitlines()[0][:160],
                           **({"models": list(models)} if models else {}), **({"varies": True} if varies else {}), **({"not_ai": True} if not_ai else {}),
                           "by": by, "date": date.today().isoformat(), **({"why": " ".join(why.split())[:300]} if why.strip() else {})}
    rows = sorted(answers.values(), key=lambda r: (str(r.get("file")), r["id"]))
    target, draft = project / FILE, project / f".{FILE}.tmp"
    write(draft, _HEADER + yaml.safe_dump({"answers": rows}, sort_keys=False, allow_unicode=True, width=1000))
    os.replace(draft, target)
    return answers[call["id"]]


def _lines(project: Path, file: str) -> list[str]:
    path = (project / file).resolve()
    return read(path).splitlines() if path.is_relative_to(project.resolve()) and path.is_file() else []


def call_text(project: Path, file: str, line: int) -> str:
    """The first line of the call, and those just below that speak of its model: what must stay the same for an answer to hold."""
    lines = _lines(project, file)[max(0, line - 1):line + 11]
    kept = lines[:1] + [x for x in lines[1:] if re.search(r"model", x, re.I)]
    return "\n".join(" ".join(x.split()) for x in kept) or "?"


def identify(project: Path, calls: list[dict]) -> None:
    """Give each of the *calls* an id that does not depend on its line."""
    seen: dict[tuple, int] = {}
    for c in sorted(calls, key=lambda c: (c["file"], c["line"])):
        key = (c["file"], call_text(project, c["file"], c["line"]))
        seen[key] = seen.get(key, 0) + 1                    # the second one with the same text is another call
        c["id"] = hashlib.sha256("\0".join([*key, str(seen[key])]).encode()).hexdigest()[:8]


def apply(project: Path, calls: list[dict], issues: list[str] | None = None) -> int:
    """Put the answers of the project in its *calls*, and return how many answers no longer match any. What the code confirms needs no answer."""
    identify(project, calls)
    answers = load(project, issues)
    for c in calls:
        a = answers.get(c["id"])
        if not a or c["state"] == "named":
            continue
        for key in ("models", "varies", "by", "why"):
            c.pop(key, None)
        c |= {k: a[k] for k in ("models", "varies", "why") if a.get(k)} | {"by": a["by"]}
        c["state"] = SUGGESTED if a["by"] == CLAUDE else NOT_AI if a.get("not_ai") else ANSWERED
        if a["by"] == CLAUDE and a.get("not_ai"):
            c["suggestsNotAi"] = True
    return len(set(answers) - {c["id"] for c in calls})


def models_said(calls: list[dict]) -> list[tuple[str, str, int]]:
    """(model, file, line) for those that only the answers name."""
    return [(m, c["file"], c["line"]) for c in calls if c["state"] == ANSWERED for m in c.get("models", [])]


def questions(project: Path, calls: list[dict], models: list[tuple[str, str]], every: bool = False) -> list[dict]:
    """What is left to ask, with the code around it and the *models* of the project, (name, file), that may be the answer."""
    from aibom.scanner.model_search import could_be
    out = []
    for c in calls:
        if c["state"] not in OPEN and not (every and c["state"] in ("likely", "choice")):
            continue
        lines = _lines(project, c["file"])
        first = max(1, c["line"] - 3)
        out.append(c | {"code": [{"line": n, "text": lines[n - 1][:200]} for n in range(first, min(len(lines), c["line"] + 8) + 1)],
                        "candidates": could_be(c["state"] != SUGGESTED and c.get("models") or [m for m, _ in sorted(models, key=lambda x: x[1] != c["file"])], c["provider"])[:6]})
    return out
