"""What veribom shows in a terminal: the krill, the steps of a scan, and its result on one screen."""
import os
import re
import time
from pathlib import Path, PurePosixPath

from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from aibom.compliance.priorities import ACT, REVIEW, SOON
from aibom.panel import SAFE_COMMAND, sentence
from aibom.report import ai_use, contents, describe, gaps, text

PINK, MARK = "#ff8fa0", "bold black on #ffe14d"
COMMAND = "bold #e5b800"        # readable on a dark and on a light background
LEVEL_COLOR = {ACT: "#e06c6c", SOON: "#f0c070", REVIEW: "#78b4f0"}

# Two pixels per character, one above the other. The eyes are holes
_KRILL = ("b...b......", ".b...b.....", ".bbbbbbb...", ".bkbbkbbb..", ".bkbbkbbbb.", ".bbbbbbbbb.", "..b.b.b.bbb", "..........b")
_POSES = {
    "calm": {},
    "right": {3: ".bbkbbkbb..", 4: ".bbkbbkbbb."},
    "blink": {3: ".bbbbbbbb.."},
}
_READING = ("calm",) * 6 + ("right",) * 6 + ("blink",)
# With no tool, it is the line to write in the file that lists the packages
_INSTALL = re.compile(r"^(?:(npm install|yarn add|pnpm add|uv add|poetry add|pdm add|pipenv install) )?([^\s:]+)$")


def krill(pose: str = "calm", step: int = 0) -> Text:
    rows = [_POSES[pose].get(i, r) for i, r in enumerate(_KRILL)]
    if step % 2:
        rows[6] = ".b.b.b..bbb"
    lines = ("".join({(1, 1): "█", (1, 0): "▀", (0, 1): "▄", (0, 0): " "}[a == "b", b == "b"] for a, b in zip(up, down))
             for up, down in zip(rows[::2], rows[1::2]))
    return Text("\n".join(lines), style=PINK, no_wrap=True)


def has_krill(console: Console) -> bool:
    """Only for a person looking at a terminal that can draw it."""
    return (console.is_terminal and not console.is_dumb_terminal and not console.legacy_windows and not console.no_color
            and console.color_system is not None and console.encoding.startswith("utf") and console.width >= 60
            and not os.environ.get("CI"))


def _beside(drawing: Text | None, *lines) -> Table:
    grid = Table.grid(padding=(0, 3, 0, 0))
    if drawing:
        grid.add_column(no_wrap=True, width=11)
    grid.add_column()
    body = Table.grid()
    for line in lines:
        body.add_row(line)
    grid.add_row(*([drawing] if drawing else []), body)
    return grid


# ── during the scan ───────────────────────────────────────────────────────────

_STEPS = {
    "libraries": ("Lendo as bibliotecas", "Reading the packages"),
    "models": ("Procurando modelos e datasets", "Looking for models and datasets"),
    "licenses": ("Conferindo as licenças", "Checking the licenses"),
    "data": ("Seguindo os dados até as IAs", "Following the data to the AIs"),
    "review": ("Enviando o código que usa IA para {}", "Sending the code that uses AI to {}"),
    "flaws": ("Consultando falhas conhecidas", "Looking up known flaws"),
    "result": ("Juntando o resultado", "Putting the result together"),
}


class Steps:
    """The step a scan is at. It leaves nothing behind, and prints nothing when nobody is looking."""

    def __init__(self, console: Console, name: str, lang: str, quiet: bool = False):
        self._name, self._pt, self._began = name, lang == "pt", time.monotonic()
        self._krill, self._step = has_krill(console), ""
        self._live = Live(console=console, get_renderable=self._draw, refresh_per_second=6, transient=True)
        self._on = console.is_terminal and not quiet

    def now(self, step: str, detail: str = "") -> None:
        self._step = _STEPS[step][not self._pt].format(detail)

    def start(self) -> None:
        if self._on:
            self._live.start()

    def stop(self) -> None:
        if self._on:
            self._live.stop()

    def __enter__(self) -> "Steps":
        self.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop()

    def _draw(self) -> Table:
        seconds = time.monotonic() - self._began
        frame = int(seconds * 6)
        return _beside(krill(_READING[frame % len(_READING)], frame // 2) if self._krill else None,
                       Text(self._name, style="bold"), Text(f"{self._step}{'.' * (frame // 2 % 4)}"),
                       Text(f"{seconds:.0f}s", style="dim"))


# ── the result ────────────────────────────────────────────────────────────────

def print_report(console: Console, bom: dict, verdict: str, color: str, name: str, lang: str, file: str, path: str) -> None:
    """One screen: what happens to people's data, what to do, what is there and what was not checked."""
    pt = lang == "pt"
    headline, also = sentence(bom, "projeto" if pt else "The project", lang)
    pad = " " if console.color_system else ""
    said = Text()
    for words, marked in headline:
        said.append(f"{pad}{words}{pad}" if marked else words, MARK if marked else "")
    lines = [Text.assemble((name, "bold"), "  ", (text(verdict, lang), f"bold {color}")), said]
    if also:
        lines.append(Text("".join(words for words, _ in also), style="dim"))
    actions = bom.get("firstActions", [])
    console.print()
    console.print(_beside(krill() if has_krill(console) else None, *lines))
    if bom.get("aiReview"):         # what the language model said is not in the sentence
        for line in ai_use(bom, lang):
            console.print(Padding(escape(line), (0, 0, 0, 2)))
    console.print()

    for level, title, notes, commands in _to_do(actions, lang):
        console.print(Text.assemble(("● ", LEVEL_COLOR[level]), (title, "bold"), "  ", (text(level, lang), LEVEL_COLOR[level])))
        for line, style in [*((n, "dim") for n in notes), *((c, COMMAND) for c in commands)]:
            # A command is copied: it must not be cut in lines
            console.print(Padding(Text(line, style=style), (0, 0, 0, 2)) if style == "dim" else Text(f"  {line}", style=style), soft_wrap=style != "dim")
        console.print()
    if not actions:
        console.print(f"{text('nothing', lang)}\n")

    table = Table.grid(padding=(0, 3, 0, 0))
    table.add_column(style="dim", no_wrap=True)
    table.add_column()
    for label, value in contents(bom, lang):
        table.add_row(label, escape(value))
    console.print(table)
    if missing := gaps(bom, lang):
        console.print(f"\n[bold]{'Não deu para verificar' if pt else 'Could not be checked'}[/]")
        for line in missing:
            console.print(Text.assemble(("? ", "#78b4f0"), line))
    project = "" if Path(path).resolve() == Path.cwd() else f' --project "{path}"'
    console.print()
    console.print(Text.assemble(("Para ver no código: " if pt else "To see it in the code: ", "dim"), (f"veribom dashboard{project}", COMMAND)), soft_wrap=True)
    console.print(Text(f"{'Lista completa' if pt else 'Full list'}: {file}", style="dim"), soft_wrap=True)


def _to_do(actions: list[dict], lang: str) -> list[tuple[str, str, list[str], list[str]]]:
    """(level, title, notes, commands) of each thing to do. The upgrades that one command solves are one thing."""
    pt = lang == "pt"
    out: list = []
    together: dict[tuple, list[dict]] = {}
    for a in actions:
        command = a.get("command") or ""
        match = _INSTALL.match(command) if SAFE_COMMAND.fullmatch(command) else None
        if a["kind"] == "upgrade" and a["direct"] and a["to"] and match:
            where = a["files"][0] if a["files"] else "."
            key = (a["level"], match[1], str(PurePosixPath(where).parent) if match[1] else where)
            if key in together:
                together[key].append(a)
                continue
            together[key] = [a]
            out.append(key)
        else:
            out.append(a)
    done = []
    for item in out:
        if isinstance(item, dict):
            words = describe(item, lang)
            command = item.get("command") or ""
            # The names come from the scanned project: only a plain command is offered to be copied
            safe = bool(SAFE_COMMAND.fullmatch(command))
            how = [x for x in words.how.removeprefix(command).strip().splitlines() if x]
            why = _flaws([item], pt) if item["kind"] == "upgrade" else words.why
            # A name of a package or of a file is written as it is
            why = why if item["kind"] in ("indirect", "personal_in_git") else _capital(why)
            done.append((item["level"], words.title, [why, *map(_capital, how)], [command] if safe else []))
            continue
        group = together[item]
        names = [a["package"] for a in group]
        title = describe(group[0], lang).title if len(group) == 1 else ("Atualize " if pt else "Upgrade ") + (
            " e " if pt else " and ").join([", ".join(names[:-1]), names[-1]])
        notes = [_flaws(group, pt)]
        if big := [a["package"] for a in group if a["bigJump"]]:
            notes.append((f"Salto grande de versão em {', '.join(big)}: teste antes, o código pode precisar mudar" if pt else
                          f"A big version jump in {', '.join(big)}: test it first, the code may need changes"))
        if left := [a["package"] for a in group if a.get("left")]:
            notes.append(f"Ainda há falha grave sem correção em {', '.join(left)}" if pt else
                         f"Some serious flaws in {', '.join(left)} have no fix yet")
        if item[2] != ".":
            notes.append(f"Em {item[2]}" if pt else f"In {item[2]}")
        packages = [_INSTALL.match(a["command"])[2] for a in group]
        done.append((item[0], title, notes, [f"{item[1]} {' '.join(packages)}"] if item[1] else packages))
    return done


def _capital(line: str) -> str:
    return line[:1].upper() + line[1:]


def _flaws(group: list[dict], pt: bool) -> str:
    n, critical = sum(a["flaws"] for a in group), sum(a["critical"] for a in group)
    out = f"{n} {('falha grave' if n == 1 else 'falhas graves') if pt else ('serious flaw' if n == 1 else 'serious flaws')}"
    if critical:
        out += f", {critical} {('crítica' if critical == 1 else 'críticas') if pt else 'critical'}"
    if any(a["exploited"] for a in group):
        out += ". JÁ USADA EM ATAQUES REAIS" if pt else ". ALREADY USED IN REAL ATTACKS"
    return out
